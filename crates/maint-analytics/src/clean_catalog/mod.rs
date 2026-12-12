use maint_core::config::Policy;
use maint_core::rules::{
    merge_rule_specs, merge_zone_specs, resolve_origin_path, HostPathEnv, PathOriginSpec,
    RecognitionZoneSpec, RegisteredRuleSpec,
};
use maint_win32::{resolve_known_folder_path, WinKnownFolder};
use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;

/// Build [`HostPathEnv`] once per scan/clean pass using live env dirs, `SHGetKnownFolderPath` fallbacks, and SSOT toolchain cache overrides.
#[must_use]
pub fn build_host_path_env(policy: &Policy) -> HostPathEnv {
    let resolve_env_or_known = |env_key: &str, kf: WinKnownFolder| -> PathBuf {
        std::env::var(env_key)
            .ok()
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(|| resolve_known_folder_path(kf))
            .unwrap_or_default()
    };
    let sys_drv = policy.resolved_system_drive();
    let sys_root = std::env::var("SystemRoot")
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| resolve_known_folder_path(WinKnownFolder::Windows))
        .unwrap_or_else(|| PathBuf::from(format!(r"{sys_drv}\Windows")));
    let prog_data = std::env::var("ProgramData")
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| resolve_known_folder_path(WinKnownFolder::ProgramData))
        .unwrap_or_else(|| PathBuf::from(format!(r"{sys_drv}\ProgramData")));
    let home = resolve_env_or_known("USERPROFILE", WinKnownFolder::Profile);
    let local_app_low = {
        let env_or_kf = resolve_env_or_known("LOCALAPPDATALOW", WinKnownFolder::LocalAppDataLow);
        if !env_or_kf.as_os_str().is_empty() {
            env_or_kf
        } else if !home.as_os_str().is_empty() {
            home.join(r"AppData\LocalLow")
        } else {
            PathBuf::new()
        }
    };
    let mut env = HostPathEnv {
        home,
        local_app: resolve_env_or_known("LOCALAPPDATA", WinKnownFolder::LocalAppData),
        local_app_low,
        app_data: resolve_env_or_known("APPDATA", WinKnownFolder::RoamingAppData),
        program_data: prog_data,
        sys_root,
        sys_drive: sys_drv,
        dev_root: policy.resolved_dev_drive(),
        env_vars: BTreeMap::new(),
        tool_cache_paths: crate::discovery::probe_tool_cache_paths(),
    };
    env.populate_tool_cache_from_env();
    env
}

mod resolvers;
mod rules_apps;
mod rules_core;
mod rules_system;

#[cfg(feature = "full-scanners")]
pub(crate) use resolvers::discover_rustup_tmp_roots_with_env;
pub(crate) use resolvers::{
    resolve_toolchain_store_dirs_with_env, resolve_toolchain_store_roots_with_env,
};

/// Borrow the cached built-in declarative rule specs (`OnceLock`-backed; zero repeated heap allocations).
#[must_use]
pub fn builtin_registered_rules_slice() -> &'static [RegisteredRuleSpec] {
    static BUILTIN_RULES: std::sync::OnceLock<Vec<RegisteredRuleSpec>> = std::sync::OnceLock::new();
    BUILTIN_RULES
        .get_or_init(|| {
            let mut rules = rules_core::core_registered_rules();
            rules_apps::append_app_rules(&mut rules);
            rules_system::append_extended_rules(&mut rules);
            rules
        })
        .as_slice()
}

/// Unified built-in declarative rule specs (`CleanerML`-inspired SSOT covering OS temp, Dev Drive, and blindspots).
#[must_use]
pub fn builtin_registered_rules() -> Vec<RegisteredRuleSpec> {
    builtin_registered_rules_slice().to_vec()
}

/// Effective recognition zones merging built-in defaults with `policy.registered_zones`.
#[must_use]
pub fn effective_recognition_zones(policy: &Policy) -> Vec<RecognitionZoneSpec> {
    merge_zone_specs(&policy.scan_zones, &policy.registered_zones)
}

/// Effective rules merging built-in catalog + internalized manual rules with `policy.registered_rules`.
#[must_use]
pub fn effective_registered_rules(policy: &Policy) -> Vec<RegisteredRuleSpec> {
    merge_rule_specs(builtin_registered_rules(), &policy.registered_rules)
}

/// Complete ordered list of `T1_USER_AUTO_SAFE` cleanup categories combining imperative [`crate::clean::CLEANUP_RULES`] and declarative catalog rules.
#[must_use]
pub fn all_t1_safe_clean_categories(policy: &Policy) -> Vec<String> {
    let mut ids: Vec<String> = Vec::new();
    #[cfg(feature = "full-scanners")]
    for rule in crate::clean::CLEANUP_RULES {
        if rule.action_tier == "T1_USER_AUTO_SAFE" && !ids.iter().any(|x| x == rule.id) {
            ids.push(rule.id.to_owned());
        }
    }
    for id in default_safe_clean_categories(policy) {
        if !ids.iter().any(|x| x == &id) {
            ids.push(id);
        }
    }
    ids
}

/// Default safe auto-clean categories (`T1_USER_AUTO_SAFE`, `cleanable = true`) resolved from [`effective_registered_rules`].
#[must_use]
pub fn default_safe_clean_categories(policy: &Policy) -> Vec<String> {
    let mut ids: Vec<String> = Vec::new();
    for rule in effective_registered_rules(policy) {
        if rule.cleanable
            && rule.action_tier == "T1_USER_AUTO_SAFE"
            && !rule.id.trim().is_empty()
            && !ids.iter().any(|x| x == &rule.id)
        {
            ids.push(rule.id);
        }
    }
    if ids.is_empty() {
        vec!["A1".to_owned(), "A3".to_owned()]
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
        if let Some(origin) = &r.origin {
            if let Some(resolved) = resolve_origin_path(origin, env) {
                for base in [&env.home, &env.local_app, &env.app_data] {
                    if !base.as_os_str().is_empty() {
                        if let Ok(rel) = resolved.strip_prefix(base) {
                            if let Some(first) = rel.components().next() {
                                let seg = first.as_os_str().to_string_lossy().to_ascii_lowercase();
                                if !seg.is_empty() && seg != ".local" {
                                    skip.insert(seg);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    skip
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_catalog_entries_are_well_formed_and_consistent() {
        #[cfg(feature = "full-scanners")]
        for rule in crate::clean::CLEANUP_RULES {
            assert_eq!(rule.action_tier, "T1_USER_AUTO_SAFE");
            assert!(!rule.id.is_empty());
        }
        let builtin = builtin_registered_rules();
        assert!(builtin.len() >= 22);
        for r in &builtin {
            assert!(!r.id.is_empty());
            assert!(!r.name.is_empty());
            assert!(matches!(
                r.action_tier.as_str(),
                "T0_REPORT" | "T1_USER_AUTO_SAFE" | "T2_CONFIRM" | "T3_ELEVATED"
            ));
        }
        let cat_ids: HashSet<&str> = builtin.iter().map(|r| r.id.as_str()).collect();
        assert!(cat_ids.contains("A1"));
        assert!(cat_ids.contains("A3"));
        assert!(cat_ids.contains("B2"));
        assert!(cat_ids.contains("B4"));

        let edge_root = builtin.iter().find(|r| r.name == "浏览器/CEF缓存: Edge");
        assert_eq!(edge_root.map(|r| r.action_tier.as_str()), Some("T0_REPORT"));
        let edge_cache = builtin
            .iter()
            .find(|r| r.name == "Edge 磁盘缓存 (Cache_Data)");
        assert_eq!(
            edge_cache.map(|r| r.action_tier.as_str()),
            Some("T2_CONFIRM")
        );
        assert!(builtin.iter().any(|r| r.name.contains("D3DSCache")));
        assert!(builtin.iter().any(|r| r.name.contains("CrashDumps")));
        assert!(builtin.iter().any(|r| r.name.contains("Bun")));
        assert!(builtin.iter().any(|r| r.name.contains("NuGet")));
    }
}
