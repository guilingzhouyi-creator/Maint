use super::{CustomCommandMeasureSpec, Policy};
use crate::config::expand_env_vars;
use crate::error::{MaintError, Result};
use crate::rules::{is_valid_registry_id, validate_zones_rules_and_autogc};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

pub fn validate_non_neg(name: &str, v: f64) -> Result<()> {
    if !v.is_finite() || v < 0.0 {
        return Err(MaintError::InvalidConfig(format!(
            "{name} must be finite and >= 0 (got {v})"
        )));
    }
    Ok(())
}

pub(super) fn validate_policy_body(policy: &Policy) -> Result<()> {
    let t = &policy.thresholds;
    policy.autogc.validate()?;
    policy.clean_behavior.validate(policy)?;
    if let Some(gc) = &policy.resource_gc {
        gc.validate()?;
    }
    if let Some(git) = &policy.git_probe {
        git.validate(policy.code_roots.len())?;
    }
    if let Some(probe) = &policy.project_cache_probe {
        probe.validate()?;
    }
    policy.hardware_guard.validate()?;
    policy.session_governance.validate()?;
    policy.mcp.validate()?;
    policy.governance_runtime.validate()?;
    for (name, v) in [
        (
            "thresholds.system_volume_free_healthy_gib",
            t.system_volume_free_healthy_gib,
        ),
        (
            "thresholds.system_volume_free_critical_gib",
            t.system_volume_free_critical_gib,
        ),
        (
            "thresholds.workspace_volume_free_healthy_gib",
            t.workspace_volume_free_healthy_gib,
        ),
        ("thresholds.wsl_vhdx_healthy_gib", t.wsl_vhdx_healthy_gib),
        ("thresholds.wsl_guest_healthy_gib", t.wsl_guest_healthy_gib),
        ("thresholds.wsl_dev_healthy_gib", t.wsl_dev_healthy_gib),
        (
            "thresholds.nonpaged_pool_warn_gib",
            t.nonpaged_pool_warn_gib,
        ),
        (
            "thresholds.nonpaged_pool_high_gib",
            t.nonpaged_pool_high_gib,
        ),
        ("thresholds.commit_warn_percent", t.commit_warn_percent),
        ("thresholds.cpu_warn_percent", t.cpu_warn_percent),
        ("thresholds.gpu_temp_warn_celsius", t.gpu_temp_warn_celsius),
        ("thresholds.gpu_temp_high_celsius", t.gpu_temp_high_celsius),
        (
            "scan_zones.os_temp_ttl_hours",
            policy.scan_zones.os_temp_ttl_hours,
        ),
        (
            "scan_zones.dev_drive_ttl_hours",
            policy.scan_zones.dev_drive_ttl_hours,
        ),
        (
            "scan_zones.ai_agents_ttl_hours",
            policy.scan_zones.ai_agents_ttl_hours,
        ),
        (
            "scan_zones.caches_blindspot_ttl_hours",
            policy.scan_zones.caches_blindspot_ttl_hours,
        ),
        (
            "scan_zones.volume_delta_reprobe_gb",
            policy.scan_zones.volume_delta_reprobe_gb,
        ),
        (
            "wsl_governor.busy_load_1m_threshold",
            policy.wsl_governor.busy_load_1m_threshold,
        ),
        (
            "wsl_governor.busy_proc_cpu_pct",
            policy.wsl_governor.busy_proc_cpu_pct,
        ),
        (
            "wsl_governor.drop_caches_min_vmmem_mb",
            policy.wsl_governor.drop_caches_min_vmmem_mb,
        ),
        (
            "wsl_governor.drop_caches_min_linux_cache_mb",
            policy.wsl_governor.drop_caches_min_linux_cache_mb,
        ),
        (
            "wsl_governor.drop_caches_cooldown_minutes",
            policy.wsl_governor.drop_caches_cooldown_minutes,
        ),
        (
            "runtime_monitoring.standby_rescue_min_low_prio_gb",
            policy.runtime_monitoring.standby_rescue_min_low_prio_gb,
        ),
        (
            "runtime_monitoring.standby_rescue_cooldown_minutes",
            policy.runtime_monitoring.standby_rescue_cooldown_minutes,
        ),
        (
            "runtime_monitoring.ws_trim_commit_pct",
            policy.runtime_monitoring.ws_trim_commit_pct,
        ),
        (
            "runtime_monitoring.ws_trim_min_idle_minutes",
            policy.runtime_monitoring.ws_trim_min_idle_minutes,
        ),
        (
            "runtime_monitoring.ws_trim_min_priv_mb",
            policy.runtime_monitoring.ws_trim_min_priv_mb,
        ),
        (
            "runtime_monitoring.ws_trim_cooldown_minutes",
            policy.runtime_monitoring.ws_trim_cooldown_minutes,
        ),
    ] {
        validate_non_neg(name, v)?;
    }
    for (key, val) in &t.rule_triggers_gib {
        if key.trim().is_empty() {
            return Err(MaintError::InvalidConfig(
                "thresholds.rule_triggers_gib contains empty key".to_owned(),
            ));
        }
        validate_non_neg("thresholds.rule_triggers_gib[]", *val)?;
    }

    let mut seen_orphan_rules = BTreeSet::new();
    for rule in &policy.runtime_monitoring.extra_orphan_rules {
        if !is_valid_registry_id(&rule.id) {
            return Err(MaintError::InvalidConfig(format!(
                "invalid runtime_monitoring.extra_orphan_rules[].id `{}`",
                rule.id
            )));
        }
        if !seen_orphan_rules.insert(rule.id.to_ascii_lowercase()) {
            return Err(MaintError::InvalidConfig(format!(
                "duplicate runtime_monitoring.extra_orphan_rules[].id `{}`",
                rule.id
            )));
        }
        validate_non_neg(
            "runtime_monitoring.extra_orphan_rules[].min_age_minutes",
            rule.min_age_minutes,
        )?;
        validate_non_neg(
            "runtime_monitoring.extra_orphan_rules[].min_priv_mb",
            rule.min_priv_mb,
        )?;
        validate_non_neg(
            "runtime_monitoring.extra_orphan_rules[].max_cpu_pct",
            rule.max_cpu_pct,
        )?;
    }
    if t.system_volume_free_healthy_gib > 0.0
        && t.system_volume_free_critical_gib > t.system_volume_free_healthy_gib
    {
        return Err(MaintError::InvalidConfig(format!(
            "thresholds.system_volume_free_critical_gib ({}) cannot exceed thresholds.system_volume_free_healthy_gib ({})",
            t.system_volume_free_critical_gib, t.system_volume_free_healthy_gib
        )));
    }
    if t.nonpaged_pool_high_gib > 0.0 && t.nonpaged_pool_warn_gib > t.nonpaged_pool_high_gib {
        return Err(MaintError::InvalidConfig(format!(
            "thresholds.nonpaged_pool_warn_gib ({}) cannot exceed nonpaged_pool_high_gib ({})",
            t.nonpaged_pool_warn_gib, t.nonpaged_pool_high_gib
        )));
    }
    if t.gpu_temp_high_celsius > 0.0 && t.gpu_temp_warn_celsius > t.gpu_temp_high_celsius {
        return Err(MaintError::InvalidConfig(format!(
            "thresholds.gpu_temp_warn_celsius ({}) cannot exceed gpu_temp_high_celsius ({})",
            t.gpu_temp_warn_celsius, t.gpu_temp_high_celsius
        )));
    }
    if policy.wsl_clean.keep_vsc_versions == 0 || policy.wsl_clean.keep_nvm_versions == 0 {
        return Err(MaintError::InvalidConfig(
            "wsl_clean.keepVscVersions and keepNvmVersions must be >= 1".to_owned(),
        ));
    }
    for (name, rx) in [
        ("temp_exclude_regex", &policy.temp_exclude_regex),
        ("exclude_dir_regex", &policy.exclude_dir_regex),
    ] {
        if !rx.trim().is_empty() && crate::pool::global_regex_pool().get_or_compile(rx).is_err() {
            return Err(MaintError::InvalidConfig(format!(
                "invalid regex in {name}: {rx}"
            )));
        }
    }
    let ep = policy.inference_governance.endpoint.trim();
    if !ep.is_empty() && !ep.starts_with("http://") && !ep.starts_with("https://") {
        return Err(MaintError::InvalidConfig(format!(
            "inference_governance.endpoint must start with http:// or https:// (got {ep})"
        )));
    }
    validate_zones_rules_and_autogc(
        &policy.registered_zones,
        &policy.registered_rules,
        &policy.registered_autogc_paths,
        None,
        |p| policy.is_protected_path(p),
    )?;
    validate_custom_measures(&policy.custom_measures, |p| policy.is_protected_path(p))?;
    for (field, roots, allow_protected) in [
        (
            "autogc.immutable_dedup_roots",
            &policy.autogc.immutable_dedup_roots,
            false,
        ),
        (
            "autogc.wof_cold_compress_roots",
            &policy.autogc.wof_cold_compress_roots,
            false,
        ),
        (
            "autogc.gc_protected_roots",
            &policy.autogc.gc_protected_roots,
            true,
        ),
    ] {
        for raw in roots {
            let t = raw.trim();
            if t.is_empty() {
                continue;
            }
            if t.contains("..") {
                return Err(MaintError::InvalidConfig(format!(
                    "{field} cannot contain '..': {t}"
                )));
            }
            let p = PathBuf::from(expand_env_vars(t));
            if p.components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
            {
                return Err(MaintError::InvalidConfig(format!(
                    "{field} expanded path cannot contain '..': {}",
                    p.display()
                )));
            }
            if crate::rules::is_shallow_system_root(&p) {
                return Err(MaintError::InvalidConfig(format!(
                    "{field} refuses shallow OS/drive root `{}`",
                    p.display()
                )));
            }
            if !allow_protected && policy.is_protected_path(&p) {
                return Err(MaintError::ProtectedPath {
                    path: p.display().to_string(),
                });
            }
        }
    }
    for cm in &policy.custom_project_markers {
        if let Some(days) = cm.max_age_days {
            validate_non_neg("custom_project_markers[].max_age_days", days)?;
        }
    }
    let mut seen_adapters = BTreeSet::new();
    for ad in &policy.agent_adapters {
        if !is_valid_registry_id(&ad.id) {
            return Err(MaintError::InvalidConfig(format!(
                "invalid agent_adapters[].id `{}` (allowed: [A-Za-z0-9_-])",
                ad.id
            )));
        }
        if !seen_adapters.insert(ad.id.to_ascii_lowercase()) {
            return Err(MaintError::InvalidConfig(format!(
                "duplicate agent_adapters[].id `{}`",
                ad.id
            )));
        }
        if let Some(sqlite_spec) = ad.parser.as_ref().and_then(|p| p.sqlite_spec.as_ref()) {
            sqlite_spec.validate()?;
        }
    }
    let mut seen_plugins = BTreeSet::new();
    for pl in &policy.context_governance.monitored_plugins {
        if !is_valid_registry_id(&pl.id) {
            return Err(MaintError::InvalidConfig(format!(
                "invalid context_governance.monitored_plugins[].id `{}`",
                pl.id
            )));
        }
        if !seen_plugins.insert(pl.id.to_ascii_lowercase()) {
            return Err(MaintError::InvalidConfig(format!(
                "duplicate context_governance.monitored_plugins[].id `{}`",
                pl.id
            )));
        }
    }
    let mut seen_companions = BTreeSet::new();
    for comp in &policy.companion_supervisors {
        comp.validate()?;
        if !seen_companions.insert(comp.id.to_ascii_lowercase()) {
            return Err(MaintError::InvalidConfig(format!(
                "duplicate companion_supervisors[].id `{}`",
                comp.id
            )));
        }
    }
    policy.tasks_catalog.validate()?;
    for rule in &policy.custom_ledger_category_rules {
        if rule.pattern.trim().is_empty() || rule.category.trim().is_empty() {
            return Err(MaintError::InvalidConfig(
                "custom_ledger_category_rules[] requires non-empty pattern and category".to_owned(),
            ));
        }
    }
    let ext_exp = policy.mcp.extensions_exposure.trim().to_ascii_lowercase();
    if !ext_exp.is_empty() && !matches!(ext_exp.as_str(), "auto" | "always" | "full_only" | "off") {
        return Err(MaintError::InvalidConfig(format!(
            "mcp.extensions_exposure must be 'auto', 'always', 'full_only', or 'off' (got '{}')",
            policy.mcp.extensions_exposure
        )));
    }
    Ok(())
}

fn validate_custom_measures<F>(specs: &[CustomCommandMeasureSpec], is_protected: F) -> Result<()>
where
    F: Fn(&Path) -> bool,
{
    const SHELL_METACHARS: &[char] = &[';', '&', '|', '>', '<', '`', '$', '\r', '\n', '\0', '"'];
    let mut seen = BTreeSet::new();
    for m in specs {
        if !is_valid_registry_id(&m.id) {
            return Err(MaintError::InvalidConfig(format!(
                "invalid custom_measures[].id `{}` (allowed: [A-Za-z0-9_-])",
                m.id
            )));
        }
        if !seen.insert(m.id.to_ascii_lowercase()) {
            return Err(MaintError::InvalidConfig(format!(
                "duplicate custom_measures[].id `{}`",
                m.id
            )));
        }
        let phase = m.phase.trim().to_ascii_lowercase();
        if !matches!(phase.as_str(), "probe" | "clean" | "autogc") {
            return Err(MaintError::InvalidConfig(format!(
                "custom_measures[{}].phase must be 'probe', 'clean', or 'autogc' (got '{}')",
                m.id, m.phase
            )));
        }
        if !m.zone_id.trim().is_empty() && !is_valid_registry_id(&m.zone_id) {
            return Err(MaintError::InvalidConfig(format!(
                "custom_measures[{}].zone_id `{}` invalid",
                m.id, m.zone_id
            )));
        }
        if m.timeout_sec == 0 || m.timeout_sec > 120 {
            return Err(MaintError::InvalidConfig(format!(
                "custom_measures[{}].timeout_sec must be in 1..=120 (got {})",
                m.id, m.timeout_sec
            )));
        }
        let exe_trimmed = m.executable.trim();
        if exe_trimmed.is_empty() {
            return Err(MaintError::InvalidConfig(format!(
                "custom_measures[{}].executable cannot be empty",
                m.id
            )));
        }
        if exe_trimmed.chars().any(|c| SHELL_METACHARS.contains(&c)) || exe_trimmed.contains("..") {
            return Err(MaintError::InvalidConfig(format!(
                "custom_measures[{}].executable contains forbidden shell characters or '..'",
                m.id
            )));
        }
        let base_exe = Path::new(exe_trimmed)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(exe_trimmed)
            .to_ascii_lowercase();
        if crate::config::catalog::DISALLOWED_SHELL_EXECUTABLES.contains(&base_exe.as_str()) {
            return Err(MaintError::InvalidConfig(format!(
                "custom_measures[{}].executable `{}` is a blocked shell wrapper; specify the target binary directly",
                m.id, exe_trimmed
            )));
        }
        for arg in m.args.iter().chain(m.dry_run_args.iter()) {
            if arg.contains(['\r', '\n', '\0']) {
                return Err(MaintError::InvalidConfig(format!(
                    "custom_measures[{}] argument contains control characters",
                    m.id
                )));
            }
        }
        let wd = m.working_dir.trim();
        if !wd.is_empty() {
            if wd.contains("..") {
                return Err(MaintError::InvalidConfig(format!(
                    "custom_measures[{}].working_dir cannot contain '..'",
                    m.id
                )));
            }
            let wd_p = PathBuf::from(expand_env_vars(wd));
            if is_protected(&wd_p) {
                return Err(MaintError::ProtectedPath {
                    path: wd_p.display().to_string(),
                });
            }
        }
    }
    Ok(())
}
