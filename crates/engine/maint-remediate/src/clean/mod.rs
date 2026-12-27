mod ctx;
mod declarative;
mod dumps;
mod rules;

pub use ctx::{decode_vscode_file_uri, gc_drive_key_from_canonical};

use crate::log_retention::invoke_maint_log_retention;
use crate::reclaim_ledger::write_reclaim_event;
use ctx::{CleanRunCtx, append_line, self_record_external_clean};
use declarative::{
    clean_a10_ipch, clean_a13_rustup_pnpm, clean_b4_agent_rules, clean_declarative_rules_for_id,
};
use dumps::{clean_a12_dumps_and_logs, clean_recycle_bins};
use maint_core::config::catalog::{ACCESS_TIER_REVERSIBLE_LOCAL, FILE_CLEAN_ROTATING_LOG};
use maint_core::config::expand_env_vars;
use maint_core::error::Result;
use maint_core::logging::{LogLevel, MaintEvent, new_op_id, rotate_log_file, write_maint_event};
use maint_core::math::round_n;
use maint_core::{FastHashSet, UtcTimestamp};
use maint_observe::clean_catalog::{
    build_host_path_env, effective_registered_rules_with_overrides,
};
use maint_observe::storage_reclaim::{ReclaimLedgerEvent, build_maint_storage_reclaim_report};
use maint_win32::filesystem_ntfs::query_drive_free_gb;
use maint_win32::memory_pdh::snapshot_processes_soa;
use rules::{
    clean_a1_temp, clean_a3_ide_stores, clean_a4_pkg_caches, clean_a5_agent_sqlite_events,
    clean_a8_updaters,
};
use serde::Serialize;
use serde_json::json;
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct CleanOpts<'a> {
    pub main_dir: &'a Path,
    pub out_dir_override: Option<&'a Path>,
    pub categories: Vec<String>,
    pub paths: Vec<String>,
    pub approve: bool,
    pub max_temp_days: i64,
    pub include_wsl: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct CleanActionResult {
    pub category: String,
    pub target: String,
    #[serde(rename = "beforeMb")]
    pub before_mb: f64,
    #[serde(rename = "afterMb")]
    pub after_mb: f64,
    #[serde(rename = "freedMb")]
    pub freed_mb: f64,
    pub skipped: usize,
    pub status: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct CleanReport {
    #[serde(rename = "dryRun")]
    pub dry_run: bool,
    #[serde(rename = "opId")]
    pub op_id: String,
    #[serde(rename = "systemVolumeFreeBeforeGib")]
    pub system_volume_free_before_gib: f64,
    #[serde(rename = "systemVolumeFreeAfterGib")]
    pub system_volume_free_after_gib: f64,
    #[serde(rename = "deltaGb")]
    pub delta_gb: f64,
    #[serde(rename = "measuredFreedMb")]
    pub measured_freed_mb: f64,
    #[serde(rename = "logPath")]
    pub log_path: String,
    pub actions: Vec<CleanActionResult>,
}

/// Prune `event` table inside any enabled SQLite conversation DB (`A5`) while preserving session data.
#[cfg(feature = "sqlite-sessions")]
pub fn prune_sqlite_event_table(db_path: &Path, dry_run: bool) -> Result<(u64, u64, u64, bool)> {
    maint_sessions::sqlite_maint::prune_sqlite_event_table(db_path, dry_run)
}

#[cfg(not(feature = "sqlite-sessions"))]
pub fn prune_sqlite_event_table(_db_path: &Path, _dry_run: bool) -> Result<(u64, u64, u64, bool)> {
    Ok((0, 0, 0, true))
}

/// Declarative safe cleanup rule descriptor matching category codes in `policy.json`.
#[derive(Clone, Copy)]
pub struct CleanupRuleSpec {
    pub id: &'static str,
    pub action_tier: &'static str,
    run: fn(&mut CleanRunCtx<'_>),
}

fn clean_user_temp(ctx: &mut CleanRunCtx<'_>) {
    clean_a1_temp(ctx);
}

fn clean_package_manager_caches(ctx: &mut CleanRunCtx<'_>) {
    clean_a4_pkg_caches(ctx);
    clean_a13_rustup_pnpm(ctx);
}

fn clean_workspace_caches(ctx: &mut CleanRunCtx<'_>) {
    clean_a3_ide_stores(ctx);
    clean_a5_agent_sqlite_events(ctx);
    clean_a8_updaters(ctx);
    clean_a10_ipch(ctx);
    clean_b4_agent_rules(ctx);
}

fn clean_declarative_only(_ctx: &mut CleanRunCtx<'_>) {}

pub const CLEANUP_RULES: &[CleanupRuleSpec] = &[
    CleanupRuleSpec {
        id: "os.user_temp",
        action_tier: ACCESS_TIER_REVERSIBLE_LOCAL,
        run: clean_user_temp,
    },
    CleanupRuleSpec {
        id: "os.user_crash_dumps",
        action_tier: ACCESS_TIER_REVERSIBLE_LOCAL,
        run: clean_a12_dumps_and_logs,
    },
    CleanupRuleSpec {
        id: "os.wer_user_archive",
        action_tier: ACCESS_TIER_REVERSIBLE_LOCAL,
        run: clean_declarative_only,
    },
    CleanupRuleSpec {
        id: "os.wer_user_queue",
        action_tier: ACCESS_TIER_REVERSIBLE_LOCAL,
        run: clean_declarative_only,
    },
    CleanupRuleSpec {
        id: "os.package_manager_temp",
        action_tier: ACCESS_TIER_REVERSIBLE_LOCAL,
        run: clean_package_manager_caches,
    },
    CleanupRuleSpec {
        id: "storage.workspace_caches",
        action_tier: ACCESS_TIER_REVERSIBLE_LOCAL,
        run: clean_workspace_caches,
    },
];

/// Serial reversible local cleanup honoring `Policy::ensure_unprotected` strictly.
pub fn run_clean(opts: CleanOpts<'_>) -> Result<CleanReport> {
    let policy = maint_core::pool::global_policy_pool()
        .snapshot_for(opts.main_dir)?
        .policy;
    let out_dir = opts
        .out_dir_override
        .map(PathBuf::from)
        .unwrap_or_else(|| policy.resolved_output_dir());
    let log_dir = maint_core::OutPaths::new(&out_dir).logs_dir();
    fs::create_dir_all(&log_dir)?;

    let op_id = new_op_id("clean");
    let log_file = log_dir.join(FILE_CLEAN_ROTATING_LOG);
    let lp = maint_core::cached_logging_policy(opts.main_dir);
    let _ = rotate_log_file(&log_file, lp.max_file_bytes, lp.keep_archives, false);

    let dry_run = !opts.approve;
    if !dry_run {
        let _receipt = crate::authorize_remediate_and_consume(
            None,
            &policy,
            Some(&out_dir),
            &maint_governance::GovernanceRequest {
                op_id: &op_id,
                action_name: "clean",
                required_tier: maint_core::AccessTier::ReversibleLocal,
                dry_run: false,
                approve: true,
                target_paths: &[],
                requires_safelist: true,
                requires_delete_tree_guard: false,
            },
        )?;
    }
    let sys_drv = policy.resolved_system_drive();
    let dev_drv_opt = policy.resolved_dev_drive_prefix();
    let sys_free_before = query_drive_free_gb(&sys_drv).unwrap_or(0.0);
    let r_before = dev_drv_opt.as_deref().and_then(query_drive_free_gb);
    append_line(
        &log_file,
        &format!(
            "=== clean mode={} system_free_before={sys_free_before} GiB ===",
            if dry_run { "DRYRUN" } else { "EXECUTE" }
        ),
    );

    let procs = snapshot_processes_soa();
    let mut running_lower: FastHashSet<String> = FastHashSet::default();
    for p in &procs.names_lower {
        running_lower.insert(p.as_str().trim_end_matches(".exe").to_owned());
    }
    let is_cargo = running_lower.contains("cargo") || running_lower.contains("rustc");

    let env = build_host_path_env(&policy);
    let home = env
        .home()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let localapp = env
        .user_data()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let appdata = env
        .user_config()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let temp_dir = std::env::temp_dir();

    let clean_ov = maint_core::config_plane::global_config_plane_pool()
        .snapshot_for(opts.main_dir)
        .ok()
        .and_then(|s| s.catalog_overrides.clean_catalog.clone());
    let reg_rules = effective_registered_rules_with_overrides(&policy, clean_ov.as_ref());
    let effective_adapters = maint_observe::discovery::resolve_effective_adapters_for_home(
        Some(&policy),
        Path::new(&home),
        Path::new(&appdata),
        Some(opts.main_dir),
    );
    let mut ctx = CleanRunCtx {
        policy: &policy,
        protected_trie: policy.compiled_protected_trie(),
        opts: &opts,
        log_buf: String::with_capacity(4096),
        dry_run,
        is_cargo,
        home: &home,
        localapp: &localapp,
        appdata: &appdata,
        temp_dir: &temp_dir,
        env: &env,
        reg_rules: &reg_rules,
        effective_adapters: &effective_adapters,
        procs: &procs,
        running_lower: &running_lower,
        sys_drv: &sys_drv,
        dev_drv_opt: dev_drv_opt.as_deref(),
        by_drive: BTreeMap::new(),
        by_cat: BTreeMap::new(),
        items: Vec::new(),
        actions: Vec::new(),
        seen_targets: FastHashSet::default(),
        tot_mb: 0.0,
    };

    for cat in &opts.categories {
        ctx.log_line(&format!("--- Category {cat} ---"));
        if cat.eq_ignore_ascii_case("os.recycle_bin") || cat.eq_ignore_ascii_case("RECYCLE") {
            clean_recycle_bins(&mut ctx, &sys_drv, dry_run);
            continue;
        }
        let mut already_ran_declarative = false;
        if let Some(spec) = CLEANUP_RULES
            .iter()
            .find(|r| r.id.eq_ignore_ascii_case(cat.as_str()))
        {
            (spec.run)(&mut ctx);
            already_ran_declarative = cat.eq_ignore_ascii_case("storage.workspace_caches");
        }
        if !already_ran_declarative {
            clean_declarative_rules_for_id(
                &mut ctx,
                &env,
                &reg_rules,
                &running_lower,
                &sys_drv,
                dry_run,
                cat,
            );
        }
    }

    if opts.include_wsl || policy.wsl_clean.include_in_clean {
        ctx.log_line("--- WSL opt-in reversible clean ---");
        let wsl_res =
            crate::wsl_clean::run_wsl_safe_clean(&policy, &out_dir, dry_run, !opts.include_wsl)?;
        if !wsl_res.skipped {
            for act in wsl_res.actions {
                if !dry_run && act.status == "CLEANED" && act.freed_mb >= 0.05 {
                    self_record_external_clean(
                        &mut ctx,
                        &act.id,
                        &act.target,
                        &format!("WSL:{}", wsl_res.distro),
                        act.freed_mb,
                    );
                }
                ctx.actions.push(CleanActionResult {
                    category: act.id,
                    target: act.target,
                    before_mb: act.freed_mb,
                    after_mb: 0.0,
                    freed_mb: act.freed_mb,
                    skipped: usize::from(act.status == "DRYRUN"),
                    status: act.status,
                });
            }
        } else {
            ctx.log_line(&format!("WSL_SKIP: {}", wsl_res.skip_reason));
        }
    }

    for raw_p in &opts.paths {
        let exp = expand_env_vars(raw_p);
        let low = exp.to_ascii_lowercase();
        if is_cargo && (low.contains("target") || low.contains("cargo")) {
            ctx.log_line(&format!("SKIP_RUNNING_CARGO: {exp}"));
            continue;
        }
        ctx.remove_safe("EXPLICIT", Path::new(&exp), false);
    }

    for cm in maint_observe::json_extract::execute_custom_measures_for_phase(
        &policy,
        "clean",
        dry_run,
        opts.approve,
    ) {
        ctx.log_line(&format!(
            "CUSTOM_MEASURE [{}] status={} ok={}",
            cm.id, cm.status, cm.exit_ok
        ));
        ctx.actions.push(CleanActionResult {
            category: format!("CUSTOM:{}", cm.id),
            target: if cm.label.is_empty() { cm.id } else { cm.label },
            before_mb: 0.0,
            after_mb: 0.0,
            freed_mb: 0.0,
            skipped: usize::from(
                cm.status.starts_with("DRYRUN") || cm.status.starts_with("SKIPPED"),
            ),
            status: cm.status,
        });
    }

    let CleanRunCtx {
        by_drive,
        by_cat,
        mut items,
        actions,
        tot_mb,
        log_buf,
        ..
    } = ctx;
    if !log_buf.is_empty()
        && let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&log_file)
    {
        let _ = f.write_all(log_buf.as_bytes());
    }

    let sys_free_after = query_drive_free_gb(&sys_drv).unwrap_or(0.0);
    let r_after = dev_drv_opt.as_deref().and_then(query_drive_free_gb);
    let delta_gb = round_n(sys_free_after - sys_free_before, 2);

    let ev_data = if dry_run {
        None
    } else {
        Some(json!({
            "dryRun": false,
            "diskReclaimedMb": round_n(tot_mb, 2),
            "byDriveMb": by_drive,
            "byCategoryMb": by_cat,
            "cDeltaGb": delta_gb,
        }))
    };
    let msg = format!(
        "dryRun={dry_run} system_free_after={sys_free_after} delta=+{delta_gb} GiB measured={:.1}MB",
        tot_mb
    );
    let _ = write_maint_event(MaintEvent {
        out_dir: Some(&out_dir),
        main_dir: opts.main_dir,
        component: "clean",
        event: "clean_done",
        message: &msg,
        level: LogLevel::Info,
        op_id: &op_id,
        data: ev_data.as_ref(),
    });

    if !dry_run && tot_mb >= 0.1 {
        maint_core::sort_by_f64_key(&mut items, true, |x| x.mib);
        items.truncate(12);
        let log_leaf = log_file
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("clean.log");
        let _ = write_reclaim_event(
            &out_dir,
            opts.main_dir,
            ReclaimLedgerEvent {
                schema: 2,
                event_id: format!("clean|{op_id}"),
                ts: maint_core::now_iso_utc(),
                day: UtcTimestamp::now().to_ymd(),
                source: "clean".to_owned(),
                mode: "EXECUTE".to_owned(),
                op_id: op_id.clone(),
                log_ref: format!(r"logs\{log_leaf}"),
                realm: "DISK".to_owned(),
                disk_reclaimed_mib: round_n(tot_mb, 2),
                by_volume_mib: by_drive,
                by_category_mib: by_cat,
                system_free_before_gib: maint_core::OptF32::from_opt(Some(sys_free_before)),
                system_free_after_gib: maint_core::OptF32::from_opt(Some(sys_free_after)),
                dev_free_before_gib: maint_core::OptF32::from_opt(r_before),
                dev_free_after_gib: maint_core::OptF32::from_opt(r_after),
                items,
                ..Default::default()
            },
        );
        let _ = build_maint_storage_reclaim_report(&out_dir, opts.main_dir);
    }
    let _ = invoke_maint_log_retention(Some(&out_dir), opts.main_dir, false);
    append_line(
        &log_file,
        &format!("=== DONE system_free_after={sys_free_after} GiB (delta=+{delta_gb} GiB) ==="),
    );
    Ok(CleanReport {
        dry_run,
        op_id,
        system_volume_free_before_gib: sys_free_before,
        system_volume_free_after_gib: sys_free_after,
        delta_gb,
        measured_freed_mb: round_n(tot_mb, 2),
        log_path: log_file.display().to_string(),
        actions,
    })
}
