use maint_core::config::{CleanCatalogOverrideCfg, Policy};
use maint_core::rules::{
    HostPathEnv, PathOriginSpec, RecognitionZoneSpec, RegisteredRuleSpec, merge_rule_specs,
    merge_zone_specs, resolve_origin_path,
};
use std::collections::HashSet;
use std::path::PathBuf;

/// Build [`HostPathEnv`] once per scan/clean pass using the active [`maint_core::HostPathsPort`] anchor table and SSOT toolchain cache overrides.
#[must_use]
pub fn build_host_path_env(policy: &Policy) -> HostPathEnv {
    let mut env = HostPathEnv::from_platform_ports(policy.resolved_dev_drive());
    #[cfg(windows)]
    for (k, v) in crate::discovery::probe_tool_cache_paths() {
        env.tool_cache_paths.insert(k, v);
    }
    env.populate_tool_cache_from_env();
    env
}

mod resolvers;
mod rules_apps;
mod rules_core;
mod rules_system;
mod static_spec;

pub use rules_apps::OPTIONAL_APP_RULES;
pub use rules_core::CORE_OS_RULES;
pub use rules_system::OPTIONAL_EXT_RULES;
pub use static_spec::{CleanRuleApproval, StaticCleanRule, StaticPathOrigin, StaticRuleMatcher};

#[cfg(feature = "full-scanners")]
pub use resolvers::discover_rustup_tmp_roots_with_env;
pub use resolvers::{
    ToolchainStoreDirs, resolve_toolchain_store_dirs_with_env,
    resolve_toolchain_store_roots_with_env,
};

use static_spec::DEFAULT_STATIC_RULE;

/// Iterate every built-in static rule descriptor (`CORE_OS_RULES` followed by any optional rule slices).
pub fn all_static_clean_rules() -> impl Iterator<Item = &'static StaticCleanRule> {
    CORE_OS_RULES
        .iter()
        .chain(OPTIONAL_APP_RULES.iter())
        .chain(OPTIONAL_EXT_RULES.iter())
}

/// Return `true` when `rule` is active under `CleanCatalogOverrideCfg` (`CORE_OS_RULES` are always active).
#[must_use]
pub fn is_static_rule_enabled_for_overrides(
    rule: &StaticCleanRule,
    ov: Option<&CleanCatalogOverrideCfg>,
) -> bool {
    if !rule.enabled {
        return false;
    }
    if rule.is_core_os {
        return true;
    }
    let Some(cfg) = ov else {
        return true;
    };
    if cfg
        .disabled_packs
        .iter()
        .any(|p| p.trim().eq_ignore_ascii_case(rule.pack))
    {
        return false;
    }
    if cfg.disabled_rules.iter().any(|d| {
        let trimmed = d.trim();
        !trimmed.is_empty()
            && (trimmed.eq_ignore_ascii_case(rule.id) || trimmed.eq_ignore_ascii_case(rule.name))
    }) {
        return false;
    }
    if !cfg.enable_packs.is_empty()
        && !cfg
            .enable_packs
            .iter()
            .any(|p| p.trim().eq_ignore_ascii_case(rule.pack))
    {
        return false;
    }
    true
}

/// Borrow the cached built-in declarative rule specs (`OnceLock`-backed; materialized once via shared converter).
#[must_use]
pub fn builtin_registered_rules_slice() -> &'static [RegisteredRuleSpec] {
    static BUILTIN_RULES: std::sync::OnceLock<Vec<RegisteredRuleSpec>> = std::sync::OnceLock::new();
    BUILTIN_RULES
        .get_or_init(|| {
            all_static_clean_rules()
                .map(StaticCleanRule::to_registered_spec)
                .collect()
        })
        .as_slice()
}

fn builtin_enabled_registered_rules_slice() -> &'static [RegisteredRuleSpec] {
    builtin_registered_rules_slice()
}

/// Unified built-in declarative rule specs (`CleanerML`-inspired SSOT covering OS temp and caches).
/// Prefers the active [`maint_core::PlatformRuleCatalogPort`] when supported (e.g. POSIX / custom OS),
/// falling back cleanly to the static cross-anchor catalog.
#[must_use]
pub fn builtin_registered_rules() -> Vec<RegisteredRuleSpec> {
    let catalog = maint_core::platform_ports().rule_catalog;
    if catalog.is_supported() {
        return catalog.builtin_clean_rules();
    }
    builtin_registered_rules_slice().to_vec()
}

/// Effective recognition zones merging built-in defaults with `policy.registered_zones`.
#[must_use]
pub fn effective_recognition_zones(policy: &Policy) -> Vec<RecognitionZoneSpec> {
    merge_zone_specs(&policy.scan_zones, &policy.registered_zones)
}

/// Effective rules merging built-in catalog + host rules with `policy.registered_rules`.
#[must_use]
pub fn effective_registered_rules(policy: &Policy) -> Vec<RegisteredRuleSpec> {
    effective_registered_rules_with_overrides(policy, None)
}

/// Effective rules honoring both `policy.registered_rules` and `catalog-overrides.local.json` `cleanCatalog` switches.
#[must_use]
pub fn effective_registered_rules_with_overrides(
    policy: &Policy,
    ov: Option<&CleanCatalogOverrideCfg>,
) -> Vec<RegisteredRuleSpec> {
    let catalog = maint_core::platform_ports().rule_catalog;
    if catalog.is_supported() {
        let base = catalog.builtin_clean_rules_filtered(ov);
        return if policy.registered_rules.is_empty() {
            base
        } else {
            merge_rule_specs(base, &policy.registered_rules)
        };
    }
    let ov_active = ov.is_some_and(|c| {
        !c.disabled_packs.is_empty() || !c.disabled_rules.is_empty() || !c.enable_packs.is_empty()
    });
    if !ov_active {
        if policy.registered_rules.is_empty() {
            return builtin_enabled_registered_rules_slice().to_vec();
        }
        return merge_rule_specs(builtin_registered_rules(), &policy.registered_rules);
    }
    let filtered_base: Vec<RegisteredRuleSpec> = all_static_clean_rules()
        .filter(|r| is_static_rule_enabled_for_overrides(r, ov))
        .map(StaticCleanRule::to_registered_spec)
        .collect();
    if policy.registered_rules.is_empty() {
        filtered_base
    } else {
        merge_rule_specs(filtered_base, &policy.registered_rules)
    }
}

/// Zero-clone read-only view of effective rules when no custom `policy.registered_rules` overlay is present.
#[must_use]
pub fn effective_registered_rules_cow(
    policy: &Policy,
) -> std::borrow::Cow<'static, [RegisteredRuleSpec]> {
    if policy.registered_rules.is_empty() {
        std::borrow::Cow::Borrowed(builtin_enabled_registered_rules_slice())
    } else {
        std::borrow::Cow::Owned(effective_registered_rules(policy))
    }
}

/// Visit effective enabled rules without cloning built-in [`RegisteredRuleSpec`] payloads.
pub fn visit_effective_registered_rules(policy: &Policy, f: impl FnMut(&RegisteredRuleSpec)) {
    visit_effective_registered_rules_with_overrides(policy, None, f);
}

/// Visit effective enabled rules honoring optional `cleanCatalog` pack/rule filters without extra clones when unconfigured.
pub fn visit_effective_registered_rules_with_overrides(
    policy: &Policy,
    ov: Option<&CleanCatalogOverrideCfg>,
    mut f: impl FnMut(&RegisteredRuleSpec),
) {
    let ov_active = ov.is_some_and(|c| {
        !c.disabled_packs.is_empty() || !c.disabled_rules.is_empty() || !c.enable_packs.is_empty()
    });
    if ov_active {
        for r in effective_registered_rules_with_overrides(policy, ov) {
            f(&r);
        }
        return;
    }
    let custom = &policy.registered_rules;
    let base = builtin_registered_rules_slice();
    if custom.is_empty() {
        for r in builtin_enabled_registered_rules_slice() {
            f(r);
        }
        return;
    }
    let mut matched_custom = vec![false; custom.len()];
    for br in base {
        let mut override_idx: Option<usize> = None;
        for (i, cr) in custom.iter().enumerate() {
            if cr.id.trim().is_empty() || cr.name.trim().is_empty() {
                continue;
            }
            if br.id.eq_ignore_ascii_case(&cr.id) && br.name.eq_ignore_ascii_case(&cr.name) {
                override_idx = Some(i);
            }
        }
        match override_idx {
            Some(idx) => {
                matched_custom[idx] = true;
                if custom[idx].enabled {
                    f(&custom[idx]);
                }
            }
            None if br.enabled => f(br),
            None => {}
        }
    }
    for (i, cr) in custom.iter().enumerate() {
        if !matched_custom[i]
            && cr.enabled
            && !cr.id.trim().is_empty()
            && !cr.name.trim().is_empty()
        {
            f(cr);
        }
    }
}

/// Canonical built-in `reversible_local` cleanup category IDs mirrored 1:1 with `maint_remediate::clean::CLEANUP_RULES`.
pub const BUILTIN_SAFE_CLEAN_RULE_IDS: &[(&str, &str)] = &[
    (
        "os.user_temp",
        maint_core::config::catalog::ACCESS_TIER_REVERSIBLE_LOCAL,
    ),
    (
        "os.user_crash_dumps",
        maint_core::config::catalog::ACCESS_TIER_REVERSIBLE_LOCAL,
    ),
    (
        "os.wer_user_archive",
        maint_core::config::catalog::ACCESS_TIER_REVERSIBLE_LOCAL,
    ),
    (
        "os.wer_user_queue",
        maint_core::config::catalog::ACCESS_TIER_REVERSIBLE_LOCAL,
    ),
    (
        "os.package_manager_temp",
        maint_core::config::catalog::ACCESS_TIER_REVERSIBLE_LOCAL,
    ),
    (
        "storage.workspace_caches",
        maint_core::config::catalog::ACCESS_TIER_REVERSIBLE_LOCAL,
    ),
];

/// Complete ordered list of `reversible_local` cleanup categories combining core and policy rules.
#[must_use]
pub fn all_reversible_clean_categories(policy: &Policy) -> Vec<String> {
    let mut ids: Vec<String> = Vec::new();
    for &(id, tier) in BUILTIN_SAFE_CLEAN_RULE_IDS {
        if tier == maint_core::config::catalog::ACCESS_TIER_REVERSIBLE_LOCAL
            && !ids.iter().any(|x| x == id)
        {
            ids.push(id.to_owned());
        }
    }
    for id in default_safe_clean_categories(policy) {
        if !ids.iter().any(|x| x == &id) {
            ids.push(id);
        }
    }
    ids
}

/// Default safe reversible auto-clean categories (`reversible_local`, `cleanable = true`) resolved from [`effective_registered_rules`].
#[must_use]
pub fn default_safe_clean_categories(policy: &Policy) -> Vec<String> {
    let mut ids: Vec<String> = Vec::new();
    visit_effective_registered_rules(policy, |rule| {
        if rule.cleanable
            && rule.action_tier == maint_core::config::catalog::ACCESS_TIER_REVERSIBLE_LOCAL
            && !rule.id.trim().is_empty()
            && !ids.iter().any(|x| x == &rule.id)
        {
            ids.push(rule.id.clone());
        }
    });
    if ids.is_empty() {
        vec![
            "os.user_crash_dumps".to_owned(),
            "os.wer_user_queue".to_owned(),
        ]
    } else {
        ids
    }
}

#[inline]
#[must_use]
pub fn resolve_rule_origin_opt(ori: &PathOriginSpec, env: &HostPathEnv) -> Option<PathBuf> {
    resolve_origin_path(ori, env)
}

/// Build dynamic blindspot directory skip-list from all active zones & resolved rules so custom zones never double-count.
#[must_use]
pub fn collect_blindspot_skip_names(
    zones: &[RecognitionZoneSpec],
    rules: &[RegisteredRuleSpec],
    env: &HostPathEnv,
) -> HashSet<String> {
    let mut skip = HashSet::new();
    for z in zones {
        for s in &z.blindspot_skip_names {
            let clean = s.trim().to_ascii_lowercase();
            if !clean.is_empty() {
                skip.insert(clean);
            }
        }
    }
    for r in rules {
        if let Some(origin) = &r.origin
            && let Some(resolved) = resolve_origin_path(origin, env)
        {
            for base in [env.home(), env.user_data(), env.user_config()]
                .into_iter()
                .flatten()
            {
                if !base.as_os_str().is_empty()
                    && let Ok(rel) = resolved.strip_prefix(base)
                    && let Some(first) = rel.components().next()
                {
                    let seg = first.as_os_str().to_string_lossy().to_ascii_lowercase();
                    if !seg.is_empty() && seg != ".local" {
                        skip.insert(seg);
                    }
                }
            }
        }
    }
    skip
}
