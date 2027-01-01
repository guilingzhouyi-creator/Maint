mod windows;

pub use windows::{
    collect_anomaly_seal_windows, is_date_sealed_by_anomaly, parse_log_utc_date,
    trim_stream_older_than_days,
};

use super::distill::invoke_maint_log_distill;
use maint_core::UtcTimestamp;
use maint_core::error::Result;
use maint_core::logging::{compress_file_to_gz, rotate_log_file};
use maint_core::math::round_n;
use maint_core::sync::named_mutex_key;
use maint_core::with_named_lock;
use maint_data::{plan_stale_dataset_cleanup, save_boot_snapshot_entry};
use maint_observe::logs::tail_reader::resolve_log_dirs;
use maint_observe::logs::types::RetentionSummary;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

/// Lifecycle retention engine v3 (`Invoke-MaintLogRetention`).
pub fn invoke_maint_log_retention(
    out_dir: Option<&Path>,
    main_dir: &Path,
    skip_external: bool,
) -> Result<RetentionSummary> {
    let cfg = maint_core::cached_logging_policy(main_dir);
    let (log_dir, rep_dir, inc_dir) = resolve_log_dirs(out_dir, &cfg);
    let arch_sub_dir = log_dir.join(maint_core::config::catalog::DIR_ARCHIVE);

    let distill_stat = invoke_maint_log_distill(out_dir, main_dir, skip_external)?;
    let mut compressed = 0usize;
    let mut reclaimed = 0usize;
    let mut saved_bytes = 0u64;

    let mtx_name = named_mutex_key(maint_core::config::catalog::IPC_MUTEX_RETENTION);
    with_named_lock(&mtx_name, 2000, || {
        compressed = compressed.saturating_add(
            maint_core::logging::flush_pending_rotated_archives(&log_dir),
        );
        let lc = &cfg.lifecycle;
        let comp_secs = lc.compress_after_days * 86_400;
        let rec_gz_secs = lc.reclaim_compressed_after_days * 86_400;
        let rec_plain_secs = lc.reclaim_stale_plain_logs_after_days * 86_400;
        let large_bytes = lc.compress_large_closed_logs_bytes.max(1024);
        let large_secs = lc.compress_large_closed_logs_after_hours * 3600;
        let now_utc = UtcTimestamp::now();

        let never_set: HashSet<String> = lc
            .never_delete
            .iter()
            .map(|s| s.to_ascii_lowercase())
            .collect();
        let prot_rxs: Vec<maint_core::CompiledRegex> = lc
            .protected_patterns
            .iter()
            .filter_map(|p| maint_core::global_regex_pool().get_or_compile(p).ok())
            .collect();
        let is_prot = |name: &str| -> bool {
            never_set.contains(&name.to_ascii_lowercase())
                || prot_rxs.iter().any(|rx| rx.is_match(name))
        };

        for main_stream in [
            log_dir.join(&cfg.central_jsonl),
            log_dir.join(&cfg.central_text),
            log_dir.join(maint_core::config::catalog::FILE_AUDIT_LOG),
        ] {
            if main_stream.is_file() {
                let _ = rotate_log_file(&main_stream, cfg.max_file_bytes, cfg.keep_archives, false);
                if let Some(saved) =
                    trim_stream_older_than_days(&main_stream, lc.compress_after_days, &arch_sub_dir)
                {
                    compressed += 1;
                    saved_bytes += saved;
                }
            }
        }

        let rb_keep_secs = cfg.rollback_backup_keep_days * 86_400;
        let hot_gz_secs = 86_400i64;
        let mut loose_root_gzs: Vec<(PathBuf, String, u64, UtcTimestamp)> = Vec::new();
        let mut pre_delete_candidates: Vec<(PathBuf, u64)> = Vec::new();
        for (dir_idx, dir_path) in [&log_dir, &rep_dir].into_iter().enumerate() {
            let is_root_log = dir_idx == 0;
            let Ok(rd) = std::fs::read_dir(dir_path) else {
                continue;
            };
            for ent in rd.flatten() {
                let p = ent.path();
                if !p.is_file() {
                    continue;
                }
                let name = p
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_owned();
                let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("");
                let Ok(meta) = ent.metadata() else { continue };
                let mt_utc = meta.modified().map(UtcTimestamp::from).unwrap_or(now_utc);
                let age_secs = (now_utc - mt_utc).num_seconds();
                let f_len = meta.len();

                if is_root_log && name.starts_with("boot-opt-backup-") {
                    if ext == "json" && age_secs > comp_secs {
                        if let Ok(Some((_, sv))) = compress_file_to_gz(&p, true) {
                            compressed += 1;
                            saved_bytes += sv;
                        }
                    } else if ext == "gz" && age_secs > rb_keep_secs {
                        pre_delete_candidates.push((p, f_len));
                    }
                    continue;
                }

                if is_prot(&name) {
                    continue;
                }

                if is_root_log && ext == "gz" {
                    if age_secs > hot_gz_secs {
                        loose_root_gzs.push((p, name, f_len, mt_utc));
                    }
                    continue;
                }

                if !matches!(ext, "log" | "md" | "txt" | "json" | "jsonl") {
                    continue;
                }
                if rec_plain_secs > 0 && age_secs > rec_plain_secs && ext == "txt" {
                    pre_delete_candidates.push((p, f_len));
                    continue;
                }
                let is_large_closed =
                    ext == "log" && f_len >= large_bytes && age_secs >= large_secs;
                if (age_secs > comp_secs || is_large_closed)
                    && let Ok(Some((_, sv))) = compress_file_to_gz(&p, true)
                {
                    compressed += 1;
                    saved_bytes += sv;
                }
            }
        }

        let boot_snap_path = log_dir.join(maint_core::config::catalog::FILE_BOOT_SNAPSHOTS_JSONL);
        if boot_snap_path.is_file()
            && let Ok(bs_res) = save_boot_snapshot_entry(
                &boot_snap_path,
                None,
                cfg.boot_snapshots_max_rows,
                cfg.boot_snapshot_keep_days,
            )
            && bs_res.changed
        {
            reclaimed += 1;
        }

        if !loose_root_gzs.is_empty() {
            let _ = std::fs::create_dir_all(&arch_sub_dir);
            for (p, name, src_len, mt_utc) in loose_root_gzs {
                let dest = arch_sub_dir.join(&name);
                if dest.exists() {
                    let dest_meta = std::fs::metadata(&dest).ok();
                    let dest_mt = dest_meta
                        .as_ref()
                        .and_then(|m| m.modified().ok())
                        .map(UtcTimestamp::from);
                    let dest_nonempty = dest_meta.as_ref().is_some_and(|m| m.len() > 0);
                    if dest_nonempty && dest_mt.is_none_or(|d| d >= mt_utc) {
                        pre_delete_candidates.push((p, src_len));
                    } else if src_len > 0 && std::fs::rename(&p, &dest).is_ok() {
                        reclaimed += 1;
                    }
                } else if std::fs::rename(&p, &dest).is_err() && std::fs::copy(&p, &dest).is_ok() {
                    pre_delete_candidates.push((p, 0));
                }
            }
        }

        let seal_windows = collect_anomaly_seal_windows(&inc_dir, cfg.distill.adjacent_days);
        let seal_ceil_secs = cfg
            .rollback_backup_keep_days
            .max(lc.reclaim_compressed_after_days)
            * 86_400;
        let max_cap_bytes = (lc.max_total_storage_mb * 1_048_576.0) as u64;
        let mut all_stored: Vec<(bool, std::time::SystemTime, u64, PathBuf)> = Vec::new();
        let mut expired_candidates: Vec<(PathBuf, u64)> = Vec::new();
        let mut cur_sum = 0u64;
        for d in [&log_dir, &arch_sub_dir, &rep_dir] {
            let Ok(rd) = std::fs::read_dir(d) else {
                continue;
            };
            for ent in rd.flatten() {
                let p = ent.path();
                if !p.is_file() {
                    continue;
                }
                let Ok(meta) = ent.metadata() else { continue };
                let len = meta.len();
                let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                let is_gz = p.extension().and_then(|s| s.to_str()) == Some("gz");
                if is_gz && !is_prot(name) {
                    let mt = meta.modified().unwrap_or(std::time::SystemTime::UNIX_EPOCH);
                    let mt_utc = UtcTimestamp::from(mt);
                    let file_day = parse_log_utc_date(&p, mt_utc);
                    let sealed = is_date_sealed_by_anomaly(file_day, &seal_windows);
                    if !name.starts_with("boot-opt-backup-") {
                        let age_secs = (now_utc - mt_utc).num_seconds();
                        let expired = if sealed {
                            age_secs > seal_ceil_secs
                        } else {
                            age_secs > rec_gz_secs
                        };
                        if expired {
                            expired_candidates.push((p, len));
                            continue;
                        }
                    }
                    cur_sum = cur_sum.saturating_add(len);
                    all_stored.push((sealed, mt, len, p));
                } else {
                    cur_sum = cur_sum.saturating_add(len);
                }
            }
        }
        let mut delete_plan: Vec<(PathBuf, u64)> = pre_delete_candidates;
        delete_plan.extend(expired_candidates);
        if cur_sum > max_cap_bytes {
            all_stored.sort_by_key(|a| (a.0, a.1));
            for (_, _, len, p) in all_stored {
                if cur_sum <= max_cap_bytes {
                    break;
                }
                cur_sum = cur_sum.saturating_sub(len);
                delete_plan.push((p, len));
            }
        }
        let mut policy_arc_cache: Option<std::sync::Arc<maint_core::config::Policy>> = None;
        if !delete_plan.is_empty() {
            let pol = policy_arc_cache.get_or_insert_with(|| {
                maint_core::global_policy_pool()
                    .snapshot_for(main_dir)
                    .map(|s| s.policy)
                    .unwrap_or_else(|_| std::sync::Arc::new(maint_core::config::Policy::default()))
            });
            let op_id = maint_core::new_op_id("lret");
            let targets: Vec<PathBuf> = delete_plan.iter().map(|(p, _)| p.clone()).collect();
            let exec_ctx = maint_core::ExecutionContext::enter(
                None,
                None,
                None,
                maint_core::ExposurePolicy {
                    tier: maint_core::AccessTier::ReversibleLocal,
                    dry_run: false,
                    approve: true,
                    ..Default::default()
                },
                None,
            );
            if crate::authorize_remediate_and_consume(
                Some(&exec_ctx),
                pol,
                log_dir.parent(),
                &maint_governance::GovernanceRequest {
                    op_id: &op_id,
                    action_name: "logs.retention_delete_archives",
                    required_tier: maint_core::AccessTier::ReversibleLocal,
                    dry_run: false,
                    approve: true,
                    target_paths: &targets,
                    requires_safelist: false,
                    requires_delete_tree_guard: false,
                },
            )
            .is_ok()
            {
                for (p, len) in delete_plan {
                    if std::fs::remove_file(&p).is_ok() {
                        reclaimed += 1;
                        saved_bytes += len;
                    }
                }
            }
        }

        if let Some(base_out) = log_dir.parent() {
            let plan = plan_stale_dataset_cleanup(base_out, now_utc);
            if !plan.actions.is_empty() {
                let pol = policy_arc_cache.get_or_insert_with(|| {
                    maint_core::global_policy_pool()
                        .snapshot_for(main_dir)
                        .map(|s| s.policy)
                        .unwrap_or_else(|_| {
                            std::sync::Arc::new(maint_core::config::Policy::default())
                        })
                });
                let op_id = maint_core::new_op_id("lret");
                let targets: Vec<PathBuf> = plan.actions.iter().map(|a| a.path.clone()).collect();
                if crate::authorize_remediate_and_consume(
                    None,
                    pol,
                    Some(base_out),
                    &maint_governance::GovernanceRequest {
                        op_id: &op_id,
                        action_name: "logs.retention_stale_datasets",
                        required_tier: maint_core::AccessTier::ReversibleLocal,
                        dry_run: false,
                        approve: true,
                        target_paths: &targets,
                        requires_safelist: false,
                        requires_delete_tree_guard: false,
                    },
                )
                .is_ok()
                {
                    for act in plan.actions {
                        if std::fs::remove_file(&act.path).is_ok() {
                            reclaimed += 1;
                            saved_bytes += act.bytes;
                        }
                    }
                }
            }
        }

        Ok(())
    })?;

    Ok(RetentionSummary {
        distilled_bundles: distill_stat.bundles_created,
        compressed,
        reclaimed,
        saved_kb: round_n(saved_bytes as f64 / 1024.0, 1),
    })
}
