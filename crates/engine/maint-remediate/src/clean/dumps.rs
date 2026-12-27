use maint_core::UtcTimestamp;
use maint_core::math::round_n;
use maint_win32::filesystem_ntfs::{
    empty_recycle_bin_safe, is_file_locked, query_recycle_bin_bytes,
};
use std::fs;
use std::path::{Path, PathBuf};

use super::CleanActionResult;
use super::ctx::{CleanRunCtx, expand_clean_adapter_path};

pub(super) fn clean_recycle_bins(ctx: &mut CleanRunCtx<'_>, sys_drv: &str, dry_run: bool) {
    let min_mb = ctx.policy.clean_behavior.empty_recycle_bin_min_mb as f64;
    let vols = maint_win32::filesystem_ntfs::query_fixed_volumes();
    let drive_list: Vec<String> = if vols.is_empty() {
        vec![sys_drv.to_owned()]
    } else {
        vols.into_iter().map(|v| v.drive).collect()
    };
    for drv in drive_list {
        let target_rb = format!("{drv}\\$Recycle.Bin");
        if ctx.policy.is_protected_path(Path::new(&target_rb)) {
            continue;
        }
        let root_slash = format!("{drv}\\");
        let Some((rb_bytes, _)) = query_recycle_bin_bytes(Some(&root_slash)) else {
            continue;
        };
        if rb_bytes == 0 && !drv.eq_ignore_ascii_case(sys_drv) {
            continue;
        }
        let b_mb = round_n(rb_bytes as f64 / 1_048_576.0, 2);
        if dry_run || b_mb < min_mb {
            ctx.log_line(&format!(
                "DRYRUN_RECYCLE {drv} {b_mb:.1} MB (min={min_mb:.0} MB)"
            ));
            ctx.actions.push(CleanActionResult {
                category: "os.recycle_bin".to_owned(),
                target: target_rb,
                before_mb: b_mb,
                after_mb: b_mb,
                freed_mb: 0.0,
                skipped: 0,
                status: "DRYRUN".to_owned(),
            });
        } else if empty_recycle_bin_safe(Some(&root_slash)).is_ok() {
            let after_b = query_recycle_bin_bytes(Some(&root_slash)).map_or(0, |(b, _)| b);
            let a_mb = round_n(after_b as f64 / 1_048_576.0, 2);
            let freed_mb = (b_mb - a_mb).max(0.0);
            ctx.log_line(&format!("RESULT_RECYCLE {drv} {b_mb:.1} -> {a_mb:.1} MB"));
            if freed_mb > 0.0 {
                ctx.tot_mb += freed_mb;
                *ctx.by_drive.entry(drv).or_insert(0.0) += freed_mb;
                *ctx.by_cat.entry("Recycle Bin".to_owned()).or_insert(0.0) += freed_mb;
            }
            ctx.actions.push(CleanActionResult {
                category: "os.recycle_bin".to_owned(),
                target: target_rb,
                before_mb: b_mb,
                after_mb: a_mb,
                freed_mb,
                skipped: 0,
                status: "EXECUTED".to_owned(),
            });
        }
    }
}

fn clean_aged_large_logs_flat_dir(
    ctx: &mut CleanRunCtx<'_>,
    dir: &Path,
    cut_utc: UtcTimestamp,
    min_bytes: u64,
) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for ent in entries.flatten() {
        let p = ent.path();
        if !p.is_file() {
            continue;
        }
        let nm_low = p
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        let is_log =
            nm_low.ends_with(".log") || nm_low.ends_with(".log.1") || nm_low.ends_with(".log.old");
        if !is_log {
            continue;
        }
        let Ok(meta) = ent.metadata() else {
            continue;
        };
        if meta.len() < min_bytes {
            continue;
        }
        let mt = meta
            .modified()
            .ok()
            .map(UtcTimestamp::from)
            .unwrap_or_else(UtcTimestamp::now);
        if mt < cut_utc && !is_file_locked(&p) {
            ctx.remove_safe("os.user_crash_dumps", &p, false);
        }
    }
}

fn clean_crashpad_reports_dir(ctx: &mut CleanRunCtx<'_>, cp_rep: &Path) {
    if !cp_rep.is_dir() {
        return;
    }
    if let Ok(files) = fs::read_dir(cp_rep) {
        for f in files.flatten() {
            let fp = f.path();
            if fp.is_file()
                && fp
                    .extension()
                    .and_then(|s| s.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("dmp"))
                && !is_file_locked(&fp)
            {
                ctx.remove_safe("os.user_crash_dumps", &fp, false);
            }
        }
    }
}

pub(super) fn clean_a12_dumps_and_logs(ctx: &mut CleanRunCtx<'_>) {
    let cd_dir = Path::new(ctx.localapp).join("CrashDumps");
    let cut_utc = UtcTimestamp::now() - maint_core::TimeDelta::days(7);
    if let Ok(entries) = fs::read_dir(&cd_dir) {
        for ent in entries.flatten() {
            let p = ent.path();
            if p.extension().and_then(|s| s.to_str()) == Some("dmp") {
                let is_aged = ent
                    .metadata()
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .map(UtcTimestamp::from)
                    .is_some_and(|mt| mt < cut_utc);
                if is_aged && !is_file_locked(&p) {
                    ctx.remove_safe("os.user_crash_dumps", &p, false);
                }
            }
        }
    }
    let mut crashpad_dirs: Vec<PathBuf> = Vec::new();
    for ad in ctx.effective_adapters {
        if !ad.enabled {
            continue;
        }
        for raw in ad.extra_cache_dirs.iter().chain(ad.store_paths.iter()) {
            let p = expand_clean_adapter_path(raw, ctx.home)
                .join("Crashpad")
                .join("reports");
            if !crashpad_dirs.contains(&p) {
                crashpad_dirs.push(p);
            }
        }
    }
    for cp in crashpad_dirs {
        clean_crashpad_reports_dir(ctx, &cp);
    }
    let cut_7d = UtcTimestamp::now() - maint_core::TimeDelta::days(7);
    let min_log_b = 5 * 1024 * 1024;
    for base in [Path::new(ctx.localapp), Path::new(ctx.appdata)] {
        let mut stack: Vec<(PathBuf, usize)> = vec![(base.to_path_buf(), 0)];
        while let Some((cur, depth)) = stack.pop() {
            let Ok(entries) = fs::read_dir(&cur) else {
                continue;
            };
            for ent in entries.flatten() {
                let vp = ent.path();
                if !ent.file_type().is_ok_and(|t| t.is_dir() && !t.is_symlink()) {
                    continue;
                }
                let nm_low = vp
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let cfg_skip = ctx.policy.clean_behavior.skip_dirs.iter().any(|d| {
                    let dl = d.trim().to_ascii_lowercase();
                    !dl.is_empty() && nm_low == dl
                });
                if matches!(nm_low.as_str(), "temp" | "packages" | "winget" | "maint")
                    || cfg_skip
                    || ctx.policy.is_protected_path(&vp)
                {
                    continue;
                }
                clean_aged_large_logs_flat_dir(ctx, &vp, cut_7d, min_log_b);
                if depth < 2 {
                    stack.push((vp, depth + 1));
                }
            }
        }
    }
    let thumb_dir = Path::new(ctx.localapp).join(r"Microsoft\Windows\Explorer");
    if let Ok(entries) = fs::read_dir(&thumb_dir) {
        for ent in entries.flatten() {
            let p = ent.path();
            let nm = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if nm.to_ascii_lowercase().starts_with("thumbcache_")
                && let Ok(md) = ent.metadata()
                && md.is_file()
            {
                let mt = md
                    .modified()
                    .ok()
                    .map(UtcTimestamp::from)
                    .unwrap_or_else(UtcTimestamp::now);
                if mt < cut_7d && !is_file_locked(&p) {
                    ctx.remove_safe("os.user_crash_dumps", &p, false);
                }
            }
        }
    }
    let cut30 = UtcTimestamp::now() - maint_core::TimeDelta::minutes(30);
    for ad in ctx.effective_adapters {
        if !ad.enabled || ad.temp_prefixes.is_empty() {
            continue;
        }
        for raw_bin in &ad.bin_paths {
            let bin_dir = expand_clean_adapter_path(raw_bin, ctx.home);
            if let Ok(entries) = fs::read_dir(&bin_dir) {
                for ent in entries.flatten() {
                    let p = ent.path();
                    let nm = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
                    if ad
                        .temp_prefixes
                        .iter()
                        .any(|pfx| !pfx.is_empty() && nm.starts_with(pfx.as_str()))
                        && let Ok(md) = ent.metadata()
                        && md.is_file()
                    {
                        let mt = md
                            .modified()
                            .ok()
                            .map(UtcTimestamp::from)
                            .unwrap_or_else(UtcTimestamp::now);
                        if mt < cut30 {
                            ctx.remove_safe("os.user_crash_dumps", &p, false);
                        }
                    }
                }
            }
        }
    }
}
