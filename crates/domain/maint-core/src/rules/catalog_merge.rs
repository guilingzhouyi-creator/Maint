use super::env_planner::RegisteredRuleSpec;
use super::types::{
    RecognitionZoneSpec, RuleMatcherSpec, ZONE_AI_AGENTS, ZONE_CACHES_BLINDSPOT, ZONE_DEV_DRIVE,
    ZONE_OS_TEMP,
};
use crate::capabilities::CapabilityRegistry;
use crate::config::ScanZoneCfg;
use crate::error::{MaintError, Result};
use crate::pool::global_regex_pool;

/// Evaluate whether a host [`CapabilityRegistry`] satisfies a declarative capability gate token.
#[must_use]
pub fn capability_satisfied(req: &str, caps: &CapabilityRegistry) -> bool {
    let trimmed = req.trim();
    if trimmed.is_empty() {
        return true;
    }
    let low = trimmed.to_ascii_lowercase();
    match low.as_str() {
        "gpu" => caps.gpu.present,
        "nvml" => caps.gpu.nvml_available,
        "nvidia" => {
            caps.gpu.nvml_available
                || caps
                    .gpu
                    .adapter_names
                    .iter()
                    .any(|n| n.to_ascii_lowercase().contains("nvidia"))
        }
        "dev_drive" => caps.dev_drive_root.is_some(),
        "wsl" => !caps.wsl_distros.is_empty(),
        "proxy" => caps.proxy_stack.configured,
        _ if low.starts_with("toolchain:") => {
            let tc = low.trim_start_matches("toolchain:");
            caps.toolchains.iter().any(|t| t.eq_ignore_ascii_case(tc))
        }
        _ if low.starts_with("agent:") => {
            let ag = low.trim_start_matches("agent:");
            caps.agent_stores
                .iter()
                .any(|s| s.present && s.id.eq_ignore_ascii_case(ag))
        }
        _ => true,
    }
}

/// Default built-in recognition zones compatible with legacy `ScanZone` IDs.
#[must_use]
pub fn builtin_recognition_zones(cfg: &ScanZoneCfg) -> Vec<RecognitionZoneSpec> {
    builtin_recognition_zones_with_catalog(
        cfg,
        crate::config::session_cfg::default_agent_catalog_doc(),
    )
}

/// Built-in recognition zones deriving `ZONE_AI_AGENTS` skip names from the active [`crate::config::AgentCatalogDoc`].
#[must_use]
pub fn builtin_recognition_zones_with_catalog(
    cfg: &ScanZoneCfg,
    catalog: &crate::config::session_cfg::AgentCatalogDoc,
) -> Vec<RecognitionZoneSpec> {
    let ttl_or = |v: f64, def: f64| if v > 0.0 { v } else { def };
    let mut ai_skip_names: Vec<String> = Vec::new();
    for dot_dir in crate::config::catalog::collect_agent_dot_dirs(catalog) {
        let clean = dot_dir.trim_matches('\\').to_owned();
        if !clean.is_empty() && !ai_skip_names.contains(&clean) {
            ai_skip_names.push(clean);
        }
    }
    for ad in &catalog.adapters {
        if !ad.enabled {
            continue;
        }
        for name in &ad.vendor_safelist_names {
            let clean = name.trim().to_ascii_lowercase();
            if !clean.is_empty() && !ai_skip_names.contains(&clean) {
                ai_skip_names.push(clean);
            }
        }
    }
    vec![
        RecognitionZoneSpec {
            id: ZONE_OS_TEMP.to_owned(),
            label: "OS Temp & Staging".to_owned(),
            ttl_hours: ttl_or(cfg.os_temp_ttl_hours, 6.0),
            heavy: false,
            uses_dev_drive: false,
            requires_capabilities: Vec::new(),
            blindspot_skip_names: vec!["temp".to_owned(), "crashdumps".to_owned()],
            replace_blindspot_skip_names: false,
            usn_watch_prefixes: Vec::new(),
            enabled: true,
        },
        RecognitionZoneSpec {
            id: ZONE_DEV_DRIVE.to_owned(),
            label: "Dev Drive Workloads".to_owned(),
            ttl_hours: ttl_or(cfg.dev_drive_ttl_hours, 12.0),
            heavy: true,
            uses_dev_drive: true,
            requires_capabilities: vec!["dev_drive".to_owned()],
            blindspot_skip_names: Vec::new(),
            replace_blindspot_skip_names: false,
            usn_watch_prefixes: Vec::new(),
            enabled: true,
        },
        RecognitionZoneSpec {
            id: ZONE_AI_AGENTS.to_owned(),
            label: "AI Assistant Stores".to_owned(),
            ttl_hours: ttl_or(cfg.ai_agents_ttl_hours, 12.0),
            heavy: false,
            uses_dev_drive: false,
            requires_capabilities: Vec::new(),
            blindspot_skip_names: ai_skip_names,
            replace_blindspot_skip_names: false,
            usn_watch_prefixes: Vec::new(),
            enabled: true,
        },
        RecognitionZoneSpec {
            id: ZONE_CACHES_BLINDSPOT.to_owned(),
            label: "Host Caches & Blindspots".to_owned(),
            ttl_hours: ttl_or(cfg.caches_blindspot_ttl_hours, 24.0),
            heavy: true,
            uses_dev_drive: false,
            requires_capabilities: Vec::new(),
            blindspot_skip_names: crate::pal::platform_ports()
                .profile
                .default_blindspot_skip_names()
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            replace_blindspot_skip_names: false,
            usn_watch_prefixes: Vec::new(),
            enabled: true,
        },
    ]
}

/// Merge built-in recognition zones with user-registered zones (custom zones override matching IDs or append cleanly).
#[must_use]
pub fn merge_zone_specs(
    cfg: &ScanZoneCfg,
    custom: &[RecognitionZoneSpec],
) -> Vec<RecognitionZoneSpec> {
    merge_zone_specs_with_catalog(
        cfg,
        custom,
        crate::config::session_cfg::default_agent_catalog_doc(),
    )
}

/// Merge built-in recognition zones (derived from `catalog`) with user-registered zones.
#[must_use]
pub fn merge_zone_specs_with_catalog(
    cfg: &ScanZoneCfg,
    custom: &[RecognitionZoneSpec],
    catalog: &crate::config::session_cfg::AgentCatalogDoc,
) -> Vec<RecognitionZoneSpec> {
    let mut out = builtin_recognition_zones_with_catalog(cfg, catalog);
    for cz in custom {
        let id_clean = cz.id.trim();
        if id_clean.is_empty() {
            continue;
        }
        if let Some(pos) = out.iter().position(|z| z.id.eq_ignore_ascii_case(id_clean)) {
            if cz.enabled {
                if cz.replace_blindspot_skip_names {
                    out[pos] = cz.clone();
                } else {
                    let mut merged = cz.clone();
                    let mut combined = out[pos].blindspot_skip_names.clone();
                    for name in &cz.blindspot_skip_names {
                        if !combined.iter().any(|x| x.eq_ignore_ascii_case(name)) {
                            combined.push(name.clone());
                        }
                    }
                    merged.blindspot_skip_names = combined;
                    out[pos] = merged;
                }
            } else {
                out.remove(pos);
            }
        } else if cz.enabled {
            out.push(cz.clone());
        }
    }
    out.into_iter().filter(|z| z.enabled).collect()
}

/// Merge built-in rules with custom policy-registered rules (unique `(id, name, zone_id)`).
#[must_use]
pub fn merge_rule_specs(
    builtin: Vec<RegisteredRuleSpec>,
    custom: &[RegisteredRuleSpec],
) -> Vec<RegisteredRuleSpec> {
    let mut out = builtin;
    if custom.is_empty() {
        out.retain(|r| r.enabled);
        return out;
    }
    for cr in custom {
        if cr.id.trim().is_empty() || cr.name.trim().is_empty() {
            continue;
        }
        if let Some(pos) = out.iter().position(|r| {
            r.id.eq_ignore_ascii_case(&cr.id) && r.name.eq_ignore_ascii_case(&cr.name)
        }) {
            if cr.enabled {
                out[pos] = cr.clone();
            } else {
                out.remove(pos);
            }
        } else if cr.enabled {
            out.push(cr.clone());
        }
    }
    out.retain(|r| r.enabled);
    out
}

/// Check safe identifier syntax (`[A-Za-z0-9_-]{1,64}`).
#[must_use]
pub fn is_valid_registry_id(raw: &str) -> bool {
    let t = raw.trim();
    !t.is_empty()
        && t.len() <= 64
        && t.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
}

/// Validate registered recognition zones and rules for schema, regex safety, and protected-path invariants.
pub fn validate_matcher_spec(matcher: &RuleMatcherSpec, label: &str) -> Result<()> {
    match matcher {
        RuleMatcherSpec::AgedEntries { exclude_regex, .. }
            if !exclude_regex.trim().is_empty()
                && global_regex_pool().get_or_compile(exclude_regex).is_err() =>
        {
            return Err(MaintError::InvalidConfig(format!(
                "invalid excludeRegex in {label}: {exclude_regex}"
            )));
        }
        RuleMatcherSpec::VersionedSubdirs { regex, .. }
            if !regex.trim().is_empty() && global_regex_pool().get_or_compile(regex).is_err() =>
        {
            return Err(MaintError::InvalidConfig(format!(
                "invalid version regex in {label}: {regex}"
            )));
        }
        RuleMatcherSpec::AgedLogsAndBackups {
            extensions,
            exclude_path_regex,
            ..
        } => {
            if extensions.is_empty() || extensions.iter().any(|e| e.trim().is_empty()) {
                return Err(MaintError::InvalidConfig(format!(
                    "AgedLogsAndBackups in {label} requires non-empty extensions"
                )));
            }
            if !exclude_path_regex.trim().is_empty()
                && global_regex_pool()
                    .get_or_compile(exclude_path_regex)
                    .is_err()
            {
                return Err(MaintError::InvalidConfig(format!(
                    "invalid excludePathRegex in {label}: {exclude_path_regex}"
                )));
            }
        }
        RuleMatcherSpec::GlobFiles { patterns, .. }
            if patterns.is_empty() || patterns.iter().any(|p| p.trim().is_empty()) =>
        {
            return Err(MaintError::InvalidConfig(format!(
                "GlobFiles in {label} requires non-empty wildcard patterns"
            )));
        }
        _ => {}
    }
    Ok(())
}
