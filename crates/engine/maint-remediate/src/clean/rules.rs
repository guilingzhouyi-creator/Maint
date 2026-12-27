use maint_core::math::round_n;
use maint_core::pal::platform_ports;
use maint_core::rules::eval_versioned_subdirs;
use maint_observe::storage_reclaim::volume_key;
use maint_win32::filesystem_ntfs::is_file_locked;
use maint_win32::os_env::run_command_bounded;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration as StdDuration;

use super::CleanActionResult;
use super::ctx::{
    CleanRunCtx, compile_cached_regex, decode_vscode_file_uri, expand_clean_adapter_path,
    is_dir_locked, self_record_external_clean,
};
use super::prune_sqlite_event_table;

pub(super) fn clean_a1_temp(ctx: &mut CleanRunCtx<'_>) {
    let excl_rx = compile_cached_regex(&ctx.policy.temp_exclude_regex);
    let now_sys = std::time::SystemTime::now();
    let cut_days = now_sys
        .checked_sub(StdDuration::from_secs(
            (ctx.opts.max_temp_days.max(1) as u64) * 86_400,
        ))
        .unwrap_or(now_sys);
    let cut_swap = now_sys
        .checked_sub(StdDuration::from_secs(24 * 3600))
        .unwrap_or(now_sys);
    if let Ok(entries) = fs::read_dir(ctx.temp_dir) {
        for ent in entries.flatten() {
            let name_os = ent.file_name();
            let nm = name_os.to_str().unwrap_or("");
            let is_dir = ent.file_type().is_ok_and(|t| t.is_dir());
            if is_dir && nm.starts_with("proc-macro-srv") {
                continue;
            }
            if is_dir && nm.starts_with("scoped_dir") {
                let p = ent.path();
                if !is_dir_locked(&p) {
                    ctx.remove_safe("os.user_temp", &p, false);
                }
                continue;
            }
            if excl_rx.as_ref().is_some_and(|r| r.is_match(nm)) {
                continue;
            }
            let Ok(meta) = ent.metadata() else {
                continue;
            };
            let mt = meta.modified().unwrap_or(now_sys);
            if is_dir && maint_core::is_ascii_uuid(nm) && mt < cut_swap {
                let p = ent.path();
                let sf = p.join("swap.vhdx");
                if sf.is_file() && !is_file_locked(&sf) {
                    ctx.remove_safe("os.user_temp", &p, false);
                }
                continue;
            }
            if mt < cut_days {
                let p = ent.path();
                if is_dir {
                    ctx.remove_safe("os.user_temp", &p, false);
                } else if meta.len() > 0 {
                    ctx.remove_safe_with_known("os.user_temp", &p, Some(meta.len()), false);
                }
            } else if is_dir && mt < cut_swap {
                let p = ent.path();
                if fs::read_dir(&p).is_ok_and(|mut it| it.next().is_none()) {
                    ctx.remove_safe("os.user_temp", &p, false);
                }
            }
        }
    }
}

fn clean_single_ide_cache_dir(ctx: &mut CleanRunCtx<'_>, base_app: &Path, ide_busy: bool) {
    let ws_dir = base_app.join(r"User\workspaceStorage");
    if let Ok(entries) = fs::read_dir(&ws_dir) {
        for ent in entries.flatten() {
            let d = ent.path();
            let wj = d.join("workspace.json");
            if wj.is_file()
                && let Ok(raw) = fs::read_to_string(&wj)
                && let Ok(v) = maint_core::from_json_bytes::<serde_json::Value>(
                    maint_core::strip_utf8_bom(&raw).as_bytes(),
                )
            {
                // INTEROP_EXTERNAL: VS Code workspace.json uses `folder` for single-folder or `workspace` for multi-root workspaces.
                let uri_opt = v
                    .get("folder")
                    .and_then(|x| x.as_str())
                    .or_else(|| v.get("workspace").and_then(|x| x.as_str()));
                if let Some(uri) = uri_opt
                    && let Some(target_path) = decode_vscode_file_uri(uri)
                {
                    let drive_ok = target_path
                        .to_str()
                        .and_then(|s| s.get(..2))
                        .is_some_and(|drv| PathBuf::from(format!("{drv}\\")).is_dir());
                    if drive_ok && !target_path.exists() {
                        ctx.remove_safe("storage.workspace_caches", &d, false);
                    }
                }
            }
        }
    }
    if !ide_busy {
        ctx.remove_safe(
            "storage.workspace_caches",
            &base_app.join("CachedExtensionVSIXs"),
            true,
        );
        let cd_dir = base_app.join("CachedData");
        if let Ok(entries) = fs::read_dir(&cd_dir) {
            let mut dirs: Vec<_> = entries
                .flatten()
                .filter(|e| e.path().is_dir())
                .map(|e| {
                    let mt = e
                        .metadata()
                        .ok()
                        .and_then(|m| m.modified().ok())
                        .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
                    (mt, e.path())
                })
                .collect();
            dirs.sort_by_key(|a| std::cmp::Reverse(a.0));
            for (_, old_d) in dirs.into_iter().skip(1) {
                ctx.remove_safe("storage.workspace_caches", &old_d, false);
            }
        }
    }
}

fn clean_single_ide_ext_dir(ctx: &mut CleanRunCtx<'_>, ext_dir: &Path, ide_busy: bool) {
    if ide_busy || !ext_dir.is_dir() {
        return;
    }
    let obs_path = ext_dir.join(".obsolete");
    if obs_path.is_file()
        && let Ok(raw) = fs::read_to_string(&obs_path)
        && let Ok(map) = maint_core::from_json_bytes::<serde_json::Map<String, serde_json::Value>>(
            maint_core::strip_utf8_bom(&raw).as_bytes(),
        )
    {
        for (dir_name, flag) in map {
            if flag.as_bool() == Some(true) {
                let target = ext_dir.join(&dir_name);
                if target.is_dir() && !is_dir_locked(&target) {
                    ctx.remove_safe("storage.workspace_caches", &target, false);
                }
            }
        }
    }
    if let Some(rx) =
        compile_cached_regex(r"^(.*)-(\d+(?:\.\d+)+)(?:-(?:win32|linux|darwin|alpine)-[a-z0-9]+)?$")
    {
        let stale = eval_versioned_subdirs(platform_ports().fs, ext_dir, &rx, 2, false);
        for ent in stale {
            let target = ext_dir.join(&ent.name);
            if target.is_dir() && !is_dir_locked(&target) {
                ctx.remove_safe("storage.workspace_caches", &target, false);
            }
        }
    }
}

pub(super) fn clean_a3_ide_stores(ctx: &mut CleanRunCtx<'_>) {
    for ad in ctx.effective_adapters {
        if !ad.enabled {
            continue;
        }
        let lock_names: Vec<String> = if ad.process_families.is_empty() {
            let id_low = ad.id.trim().to_ascii_lowercase();
            if id_low.is_empty() {
                Vec::new()
            } else {
                vec![id_low]
            }
        } else {
            ad.process_families
                .iter()
                .map(|p| p.trim().trim_end_matches(".exe").to_ascii_lowercase())
                .filter(|p| !p.is_empty())
                .collect()
        };
        let ide_busy = !lock_names.is_empty()
            && ctx.procs.names_lower.iter().any(|p| {
                let nm = p.as_str().trim_end_matches(".exe");
                lock_names.iter().any(|l| l == nm)
            });
        for raw in &ad.extra_cache_dirs {
            let base_app = expand_clean_adapter_path(raw, ctx.home);
            if base_app.is_dir() {
                clean_single_ide_cache_dir(ctx, &base_app, ide_busy);
            }
        }
        for raw in &ad.static_asset_dirs {
            let asset_dir = expand_clean_adapter_path(raw, ctx.home);
            if asset_dir.file_name().and_then(|s| s.to_str()) == Some("extensions") {
                clean_single_ide_ext_dir(ctx, &asset_dir, ide_busy);
            } else if asset_dir.join("extensions").is_dir() {
                clean_single_ide_ext_dir(ctx, &asset_dir.join("extensions"), ide_busy);
            }
        }
    }
}

pub(super) fn clean_a5_agent_sqlite_events(ctx: &mut CleanRunCtx<'_>) {
    for ad in ctx.effective_adapters {
        if !ad.enabled || ad.db_rel.trim().is_empty() {
            continue;
        }
        let id_low = ad.id.trim().to_ascii_lowercase();
        let active = !id_low.is_empty()
            && ctx
                .procs
                .names_lower
                .iter()
                .any(|p| p.as_str().trim_end_matches(".exe").contains(&id_low));
        if active {
            ctx.log_line(&format!("SKIP_RUNNING_AGENT_{}: A5", ad.id));
            continue;
        }
        for raw_sp in &ad.store_paths {
            let store = expand_clean_adapter_path(raw_sp, ctx.home);
            for rel in ad.db_rel.split('|') {
                let rel_trimmed = rel.trim();
                if rel_trimmed.is_empty() {
                    continue;
                }
                let db_path = store.join(rel_trimmed);
                if !db_path.is_file() {
                    continue;
                }
                let Ok((cnt, before_b, after_b, ok)) =
                    prune_sqlite_event_table(&db_path, ctx.dry_run)
                else {
                    ctx.log_line(&format!(
                        "WARN_SQLITE_A5: {} open/prune failed",
                        db_path.display()
                    ));
                    continue;
                };
                if cnt == 0 {
                    continue;
                }
                let b_mb = round_n(before_b as f64 / 1_048_576.0, 2);
                let a_mb = round_n(after_b as f64 / 1_048_576.0, 2);
                let freed_mb = round_n(before_b.saturating_sub(after_b) as f64 / 1_048_576.0, 2);
                let target_str = db_path.display().to_string();
                ctx.log_line(&format!(
                    "A5 {} event_rows={cnt} integrity_ok={ok} {b_mb:.1}->{a_mb:.1} MB (freed={freed_mb:.1} MB)",
                    ad.id
                ));
                if !ctx.dry_run && freed_mb > 0.0 {
                    let drv = volume_key(&target_str, "");
                    self_record_external_clean(
                        ctx,
                        "storage.workspace_caches",
                        &target_str,
                        &drv,
                        freed_mb,
                    );
                }
                ctx.actions.push(CleanActionResult {
                    category: "storage.workspace_caches".to_owned(),
                    target: target_str,
                    before_mb: b_mb,
                    after_mb: a_mb,
                    freed_mb: if ctx.dry_run { 0.0 } else { freed_mb },
                    skipped: usize::from(!ok),
                    status: if ctx.dry_run {
                        "DRYRUN".to_owned()
                    } else {
                        "EXECUTED".to_owned()
                    },
                });
            }
        }
    }
}

pub(super) fn clean_a4_pkg_caches(ctx: &mut CleanRunCtx<'_>) {
    let npm_cache = std::env::var("npm_config_cache")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| {
            ctx.dev_drv_opt
                .map(|d| format!(r"{d}\npm-cache"))
                .unwrap_or_else(|| {
                    Path::new(ctx.localapp)
                        .join("npm-cache")
                        .display()
                        .to_string()
                })
        });
    let uv_cache = std::env::var("UV_CACHE_DIR")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| {
            ctx.dev_drv_opt
                .map(|d| format!(r"{d}\uv-cache"))
                .unwrap_or_else(|| {
                    Path::new(ctx.localapp)
                        .join(r"uv\cache")
                        .display()
                        .to_string()
                })
        });
    let pip_dir = std::env::var("PIP_CACHE_DIR")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(ctx.localapp).join(r"pip\cache"));
    ctx.remove_safe("os.package_manager_temp", &pip_dir, true);
    if ctx.dry_run {
        ctx.remove_safe("os.package_manager_temp", Path::new(&npm_cache), true);
        ctx.remove_safe("os.package_manager_temp", Path::new(&uv_cache), true);
    } else {
        let cmd_timeout =
            StdDuration::from_secs(maint_core::config::catalog::DEFAULT_CLEAN_PRUNE_TIMEOUT_SEC);
        let _ = run_command_bounded("npm", &["cache", "verify"], cmd_timeout);
        ctx.remove_safe(
            "os.package_manager_temp",
            &Path::new(&npm_cache).join("_npx"),
            true,
        );
        let _ = run_command_bounded("uv", &["cache", "prune"], cmd_timeout);
        if !ctx.is_cargo {
            let _ = run_command_bounded("cargo-cache", &["-a"], cmd_timeout);
        }
    }
    ctx.remove_safe(
        "os.package_manager_temp",
        &Path::new(ctx.home).join(r"scoop\cache"),
        true,
    );
}

pub(super) fn clean_a8_updaters(ctx: &mut CleanRunCtx<'_>) {
    let mut scan_roots = vec![Path::new(ctx.localapp).to_path_buf()];
    let programs_dir = Path::new(ctx.localapp).join("Programs");
    if programs_dir.is_dir() {
        scan_roots.push(programs_dir);
    }
    for base in scan_roots {
        let Ok(entries) = fs::read_dir(&base) else {
            continue;
        };
        for ent in entries.flatten() {
            let p = ent.path();
            let nm = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if !p.is_dir() {
                continue;
            }
            if nm.ends_with("-updater") || nm.starts_with("app_shell_cache_") {
                ctx.remove_safe("storage.workspace_caches", &p, true);
                continue;
            }
            if p.join("Update.exe").is_file() {
                let pkg_dir = p.join("packages");
                if let Ok(pkgs) = fs::read_dir(&pkg_dir) {
                    for pk in pkgs.flatten() {
                        let pp = pk.path();
                        if pp.is_file()
                            && pp
                                .extension()
                                .and_then(|s| s.to_str())
                                .is_some_and(|e| e.eq_ignore_ascii_case("nupkg"))
                        {
                            ctx.remove_safe("storage.workspace_caches", &pp, false);
                        }
                    }
                }
            }
        }
    }
}
