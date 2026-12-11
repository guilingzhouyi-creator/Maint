use super::scanners::{is_toolchain_store_root, latest_write_age_days};
use crate::clean_catalog::resolve_toolchain_store_roots_with_env;
use chrono::{DateTime, Utc};
use maint_core::config::{expand_env_vars, Policy};
use maint_core::FastHashSet;
use maint_win32::filesystem_ntfs::{
    get_dir_stats_kernel, list_top_level_entries_win32, KernelDirScanOpts,
};
use rayon::prelude::*;
use std::path::{Path, PathBuf};

pub(crate) struct DormantToolEntry {
    pub(crate) label: String,
    pub(crate) path: PathBuf,
    pub(crate) logical_bytes: u64,
    pub(crate) age_days: f64,
    pub(crate) dt: DateTime<Utc>,
    pub(crate) scope: &'static str,
}

pub(crate) fn scan_dormant_tools(
    main_dir: &Path,
    home: &Path,
    localapp: &str,
    appdata: &str,
    dev_root: Option<&Path>,
    policy: &Policy,
) -> Vec<DormantToolEntry> {
    let cfg = &policy.autogc;
    let min_bytes: u64 = cfg.resolved_dormant_tool_min_mb() * 1_048_576;
    let min_age_days = cfg.resolved_dormant_min_age_days();
    let mut skip_dot: FastHashSet<String> = [
        ".cargo",
        ".rustup",
        ".nuget",
        ".gemini",
        ".codex",
        ".claude",
        ".config",
        ".local",
        ".vscode",
        ".ssh",
        ".gnupg",
        ".cache",
        ".git",
        ".npm",
        ".pnpm-store",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    let mut skip_appdata: FastHashSet<String> = [
        "microsoft",
        "windows",
        "temp",
        "packages",
        "programs",
        "d3dscache",
        "crashdumps",
        "maint",
        "wsl",
        "nvidia",
        "nvidia corporation",
        "squirreltemp",
        "peerdistrep",
        "code",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    let mut skip_r: FastHashSet<String> = [
        "cargo",
        "rustup",
        "nuget",
        "sccache",
        "uv-cache",
        "npm-cache",
        "pnpm-store",
        "gradle",
    ]
    .into_iter()
    .chain(
        maint_core::config::catalog::SYSTEM_VOLUME_RESERVED_DIRS
            .iter()
            .copied(),
    )
    .map(str::to_owned)
    .collect();
    for cr in &policy.code_roots {
        if let Some(leaf) = std::path::Path::new(cr.trim())
            .file_name()
            .and_then(|s| s.to_str())
        {
            let low = leaf.trim().to_ascii_lowercase();
            if !low.is_empty() {
                skip_r.insert(low);
            }
        }
    }
    let cargo_env = std::env::var_os("CARGO_HOME").map(PathBuf::from);
    let rustup_env = std::env::var_os("RUSTUP_HOME").map(PathBuf::from);
    let nuget_env = std::env::var_os("NUGET_PACKAGES").map(PathBuf::from);
    let toolchain_roots = resolve_toolchain_store_roots_with_env(
        home,
        dev_root,
        cargo_env.as_deref(),
        rustup_env.as_deref(),
        nuget_env.as_deref(),
    );
    for env_p in [&cargo_env, &rustup_env, &nuget_env].into_iter().flatten() {
        if let Some(leaf) = env_p.file_name().and_then(|s| s.to_str()) {
            let low = leaf.trim().to_ascii_lowercase();
            if !low.is_empty() {
                if low.starts_with('.') {
                    skip_dot.insert(low.clone());
                }
                skip_appdata.insert(low.clone());
                skip_r.insert(low);
            }
        }
    }
    if let Some(leaf) = maint_core::global_config_plane_pool()
        .snapshot_for(main_dir)
        .ok()
        .and_then(|s| {
            PathBuf::from(expand_env_vars(&s.network.profile.proxy_root))
                .file_name()
                .map(std::ffi::OsStr::to_os_string)
        })
        .and_then(|s| s.to_str().map(ToOwned::to_owned))
    {
        let low = leaf.trim().to_ascii_lowercase();
        if !low.is_empty() {
            skip_appdata.insert(low);
        }
    }
    let home_dir = std::env::var("USERPROFILE")
        .map(PathBuf::from)
        .unwrap_or_default();
    let roam_app = std::env::var("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| home_dir.join("AppData").join("Roaming"));
    let adapters = crate::discovery::resolve_effective_adapters_for_home(
        Some(policy),
        &home_dir,
        &roam_app,
        None,
    );
    for ad in &adapters {
        if !ad.enabled {
            continue;
        }
        let id_low = ad.id.trim().to_ascii_lowercase();
        if !id_low.is_empty() {
            skip_appdata.insert(id_low);
        }
        for raw in ad.store_paths.iter().chain(ad.extra_cache_dirs.iter()) {
            let exp = expand_env_vars(raw.trim());
            if let Some(leaf) = Path::new(&exp).file_name().and_then(|s| s.to_str()) {
                let low = leaf.trim().to_ascii_lowercase();
                if low.starts_with('.') {
                    skip_dot.insert(low.clone());
                }
                if !low.is_empty() {
                    skip_appdata.insert(low.clone());
                    skip_r.insert(low);
                }
            }
        }
    }
    for raw in cfg
        .dormant_skip_extra
        .iter()
        .chain(policy.dev_drive_skip_dirs_extra.iter())
    {
        let low = raw.trim().to_ascii_lowercase();
        if low.is_empty() {
            continue;
        }
        if low.starts_with('.') {
            skip_dot.insert(low.clone());
        }
        skip_appdata.insert(low.clone());
        skip_r.insert(low);
    }

    let mut check_dirs: Vec<(String, PathBuf, &'static str)> = Vec::new();
    for ent in list_top_level_entries_win32(home) {
        if !ent.is_dir {
            continue;
        }
        let low = ent.name.to_ascii_lowercase();
        if ent.name.starts_with('.') && !skip_dot.contains(low.as_str()) {
            let p = home.join(&ent.name);
            if !is_toolchain_store_root(&p, &toolchain_roots) {
                check_dirs.push((format!("~\\{}", ent.name), p, "DotRoot"));
            }
        }
    }
    let mut scan_roots: Vec<(PathBuf, String, &'static str)> = vec![
        (
            PathBuf::from(localapp).join("Programs"),
            "Programs\\".to_owned(),
            "Programs",
        ),
        (
            PathBuf::from(localapp),
            "LocalAppData\\".to_owned(),
            "AppData",
        ),
        (PathBuf::from(appdata), "Roaming\\".to_owned(), "AppData"),
    ];
    if let Some(dr) = dev_root {
        let p = dr.to_string_lossy();
        let pfx = format!("{}\\", p.trim_end_matches(['\\', '/']));
        scan_roots.push((dr.to_path_buf(), pfx, "DevDrive"));
    }
    for (base, prefix, scope) in scan_roots {
        for ent in list_top_level_entries_win32(&base) {
            if !ent.is_dir {
                continue;
            }
            let low = ent.name.to_ascii_lowercase();
            let p = base.join(&ent.name);
            if is_toolchain_store_root(&p, &toolchain_roots) {
                continue;
            }
            if (scope == "DevDrive" && skip_r.contains(low.as_str()))
                || (scope != "DevDrive" && skip_appdata.contains(low.as_str()))
            {
                // Vendor/container wrappers may still house dormant tool/cache subdirectories at deeper levels.
                let extra_container = policy
                    .autogc
                    .blindspot_container_dirs
                    .iter()
                    .any(|d| d.trim().eq_ignore_ascii_case(low.as_str()));
                let is_container = (scope == "AppData"
                    && (extra_container
                        || matches!(
                            low.as_str(),
                            "microsoft" | "google" | "adobe" | "jetbrains" | "tencent"
                        )))
                    || (scope == "DevDrive" && extra_container);
                if is_container {
                    for sub in list_top_level_entries_win32(&p) {
                        if !sub.is_dir {
                            continue;
                        }
                        let sub_low = sub.name.to_ascii_lowercase();
                        if skip_appdata.contains(sub_low.as_str())
                            || skip_r.contains(sub_low.as_str())
                        {
                            continue;
                        }
                        let sp = p.join(&sub.name);
                        if !is_toolchain_store_root(&sp, &toolchain_roots) {
                            check_dirs.push((
                                format!("{prefix}{}\\{}", ent.name, sub.name),
                                sp,
                                scope,
                            ));
                        }
                    }
                }
                continue;
            }
            check_dirs.push((format!("{prefix}{}", ent.name), p, scope));
        }
    }

    let mut out: Vec<DormantToolEntry> = crate::pool::run_in_default_bounded_pool(|| {
        check_dirs
            .into_par_iter()
            .filter_map(|(label, p, scope)| {
                let stats = get_dir_stats_kernel(
                    &p,
                    KernelDirScanOpts {
                        compute_physical: false,
                        probe_wof_physical: false,
                        dedup_hardlinks: true,
                        ..Default::default()
                    },
                );
                if stats.logical_bytes < min_bytes {
                    return None;
                }
                let dt = if stats.max_write_ft > 0 {
                    maint_win32::filetime_to_datetime_utc(stats.max_write_ft)
                } else {
                    latest_write_age_days(&p, 3).1
                };
                let age_days = maint_core::math::round_n(
                    ((Utc::now() - dt).num_seconds().max(0) as f64) / 86_400.0,
                    1,
                );
                if age_days < min_age_days {
                    return None;
                }
                Some(DormantToolEntry {
                    label,
                    path: p,
                    logical_bytes: stats.logical_bytes,
                    age_days,
                    dt,
                    scope,
                })
            })
            .collect()
    });
    out.sort_by_key(|a| std::cmp::Reverse(a.logical_bytes));
    out
}
