use maint_core::config::catalog::ACCESS_TIER_REVERSIBLE_LOCAL;
use maint_core::math::round_n;
use maint_core::pal::platform_ports;
use maint_core::rules::{eval_versioned_subdirs, resolve_origin_path};
use maint_core::{FastHashSet, HostPathEnv, RegisteredRuleSpec, RuleMatcherSpec};
use maint_observe::clean_catalog::discover_rustup_tmp_roots_with_env;
use maint_win32::os_env::run_command_bounded;
use std::path::{Path, PathBuf};
use std::time::Duration as StdDuration;

use super::ctx::{
    CleanRunCtx, compile_cached_regex, dir_or_file_bytes, is_dir_locked, self_record_external_clean,
};
use super::prune_sqlite_event_table;

pub(super) fn clean_declarative_rules_for_id(
    ctx: &mut CleanRunCtx<'_>,
    env: &HostPathEnv,
    reg_rules: &[RegisteredRuleSpec],
    running_lower: &FastHashSet<String>,
    sys_drv: &str,
    dry_run: bool,
    cat: &str,
) {
    let policy = ctx.policy;
    for rule in reg_rules.iter().filter(|r| {
        r.cleanable
            && r.action_tier == ACCESS_TIER_REVERSIBLE_LOCAL
            && (r.id.eq_ignore_ascii_case(cat) || r.zone_id.eq_ignore_ascii_case(cat))
    }) {
        if !maint_core::should_activate_rule_detect(rule, env, &|p| p.exists()) {
            continue;
        }
        let locked = rule.lock_procs.iter().any(|lp| {
            running_lower.contains(lp.trim_end_matches(".exe").to_ascii_lowercase().as_str())
        });
        if locked {
            ctx.log_line(&format!("SKIP_LOCKED_RULE: {}", rule.id));
            continue;
        }
        let Some(ref origin) = rule.origin else {
            continue;
        };
        let Some(target) = resolve_origin_path(origin, env) else {
            continue;
        };
        if !target.exists() {
            continue;
        }
        if let Some(min_gb) = rule.trigger_gb {
            let cur_gb = dir_or_file_bytes(&target) as f64 / 1_073_741_824.0;
            if cur_gb < min_gb {
                continue;
            }
        }
        match &rule.matcher {
            RuleMatcherSpec::DirSize => {
                ctx.remove_safe(&rule.id, &target, true);
            }
            RuleMatcherSpec::SqliteHealth {
                table: Some(tbl), ..
            } if tbl == "event" && target.is_file() => {
                if let Ok((cnt, before_b, after_b, ok)) = prune_sqlite_event_table(&target, dry_run)
                    && cnt > 0
                    && !dry_run
                    && ok
                    && before_b > after_b
                {
                    self_record_external_clean(
                        ctx,
                        &rule.id,
                        &target.display().to_string(),
                        sys_drv,
                        round_n((before_b - after_b) as f64 / 1_048_576.0, 2),
                    );
                }
            }
            RuleMatcherSpec::KeepNewestSubdirs { .. }
            | RuleMatcherSpec::AgedEntries { .. }
            | RuleMatcherSpec::VersionedSubdirs { .. }
            | RuleMatcherSpec::ZombieEmptyDirs { .. }
            | RuleMatcherSpec::AgedLogsAndBackups { .. }
            | RuleMatcherSpec::GlobFiles { .. } => {
                if let Ok(ev) = maint_observe::probe_engine::evaluate_registered_rule_host(
                    rule, env, policy, false,
                ) {
                    for vp in ev.victim_paths {
                        ctx.remove_safe(&rule.id, Path::new(&vp), false);
                    }
                }
            }
            _ => {}
        }
    }
}

pub(super) fn clean_a10_ipch(ctx: &mut CleanRunCtx<'_>) {
    clean_declarative_rules_for_id(
        ctx,
        ctx.env,
        ctx.reg_rules,
        ctx.running_lower,
        ctx.sys_drv,
        ctx.dry_run,
        "storage.workspace_caches",
    );
}

pub(super) fn clean_a13_rustup_pnpm(ctx: &mut CleanRunCtx<'_>) {
    let rustup_env = std::env::var_os("RUSTUP_HOME").map(PathBuf::from);
    let dev_root_p = ctx.dev_drv_opt.map(Path::new);
    for tmp_dir in
        discover_rustup_tmp_roots_with_env(Path::new(ctx.home), dev_root_p, rustup_env.as_deref())
    {
        ctx.remove_safe("os.package_manager_temp", &tmp_dir, true);
    }
    let pw_root = ctx
        .env
        .tool_cache_paths
        .get("playwright_browsers")
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(ctx.localapp).join("ms-playwright"));
    if pw_root.is_dir()
        && let Some(rx) = compile_cached_regex(r"^(.*)-(\d+)$")
    {
        let stale = eval_versioned_subdirs(platform_ports().fs, &pw_root, &rx, 2, true);
        for ent in stale {
            let target = pw_root.join(&ent.name);
            if target.is_dir() && !is_dir_locked(&target) {
                ctx.remove_safe("os.package_manager_temp", &target, false);
            }
        }
    }
    if !ctx.dry_run {
        let _ = run_command_bounded(
            "pnpm",
            &["store", "prune"],
            StdDuration::from_secs(maint_core::config::catalog::DEFAULT_CLEAN_PRUNE_TIMEOUT_SEC),
        );
    }
}

pub(super) fn clean_b4_agent_rules(ctx: &mut CleanRunCtx<'_>) {
    clean_declarative_rules_for_id(
        ctx,
        ctx.env,
        ctx.reg_rules,
        ctx.running_lower,
        ctx.sys_drv,
        ctx.dry_run,
        "storage.workspace_caches",
    );
}
