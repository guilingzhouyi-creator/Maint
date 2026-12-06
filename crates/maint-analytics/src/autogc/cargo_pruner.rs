//! Pure Rust native Cargo artifact-graph pruner (`cargo-sweep` / `cargo-target-gc` / `-Z gc` aligned).
//!
//! Resolves active hashes inside `.fingerprint/`, protects top-level executables (`*.exe`, `*.dll`),
//! prunes unreferenced intermediate build artifacts (`deps/`, `build/`, `.fingerprint/`, `incremental/`,
//! `doc/`, `examples/`) sorted oldest-first across both root profiles and `<target-triple>/<profile>`
//! layouts without spawning external processes.

use chrono::{DateTime, Utc};
use maint_core::config::Policy;
use maint_core::error::Result;
use maint_core::{FastHashMap, FastHashSet};
use maint_win32::filesystem_ntfs::{get_dir_stats_kernel_simple, remove_tree_safe};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

#[derive(Debug, Clone, Copy, Default)]
pub struct NativeCargoPruneOpts {
    pub cap_mb: u64,
    pub max_age_days: u64,
    pub force_age_prune: bool,
    pub preserve_binaries: bool,
    pub keep_incremental_sessions: usize,
    pub dry_run: bool,
}

#[derive(Debug, Clone, Default)]
pub struct NativeCargoPruneReport {
    pub profiles_scanned: usize,
    pub protected_hashes: usize,
    pub pruned_entries: usize,
    pub reclaimed_bytes: u64,
    pub dry_run: bool,
    pub sample_pruned_paths: Vec<String>,
}

/// Extract Cargo's 16-hex metadata hash suffix from `<stem>-<hex16>[.ext]`.
#[must_use]
pub fn extract_cargo_metadata_hash(name: &str) -> Option<&str> {
    let base = name.split('.').next().unwrap_or(name);
    let (_, tail) = base.rsplit_once('-')?;
    (tail.len() == 16 && tail.bytes().all(|b| b.is_ascii_hexdigit())).then_some(tail)
}

#[derive(Debug, Clone)]
struct PrunableEntry {
    path: PathBuf,
    is_dir: bool,
    mtime_secs: i64,
    bytes: u64,
    priority: u8, // 0 = old incremental/tmp, 1 = orphan deps/build/fp, 2 = aged doc/examples, 3 = older non-active deps
}

fn entry_mtime_secs(p: &Path, meta: &fs::Metadata) -> i64 {
    let _ = p;
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

fn dir_entry_size(p: &Path, is_dir: bool) -> u64 {
    if is_dir {
        get_dir_stats_kernel_simple(p, true).physical_bytes
    } else {
        fs::symlink_metadata(p).map_or(0, |m| m.len())
    }
}

pub(crate) fn collect_cargo_profile_dirs(target_root: &Path) -> Vec<PathBuf> {
    let mut profiles = Vec::new();
    let Ok(rd) = fs::read_dir(target_root) else {
        return profiles;
    };
    for ent in rd.flatten() {
        let p = ent.path();
        if !ent.file_type().is_ok_and(|t| t.is_dir() && !t.is_symlink()) {
            continue;
        }
        let nm = ent.file_name().to_string_lossy().into_owned();
        if matches!(nm.as_str(), "tmp" | ".fingerprint" | "CACHEDIR.TAG") {
            continue;
        }
        if p.join(".fingerprint").is_dir()
            || p.join("deps").is_dir()
            || p.join("incremental").is_dir()
        {
            profiles.push(p);
        } else if let Ok(sub_rd) = fs::read_dir(&p) {
            // Cross-compile `<target-triple>/<profile>` layout
            for sub in sub_rd.flatten() {
                let sp = sub.path();
                if sub.file_type().is_ok_and(|t| t.is_dir() && !t.is_symlink())
                    && (sp.join(".fingerprint").is_dir()
                        || sp.join("deps").is_dir()
                        || sp.join("incremental").is_dir())
                {
                    profiles.push(sp);
                }
            }
        }
    }
    profiles
}

fn collect_active_fingerprint_hashes(
    fp_dir: &Path,
    active_window_secs: i64,
    now_secs: i64,
) -> (FastHashSet<String>, FastHashMap<String, i64>) {
    let mut latest_by_crate: FastHashMap<String, (i64, String)> = FastHashMap::default();
    let mut fp_mtime_by_hash: FastHashMap<String, i64> = FastHashMap::default();
    let mut active = FastHashSet::default();
    let Ok(rd) = fs::read_dir(fp_dir) else {
        return (active, fp_mtime_by_hash);
    };
    for ent in rd.flatten() {
        if !ent.file_type().is_ok_and(|t| t.is_dir() && !t.is_symlink()) {
            continue;
        }
        let name = ent.file_name().to_string_lossy().into_owned();
        let Some(hash) = extract_cargo_metadata_hash(&name) else {
            continue;
        };
        let hash_owned = hash.to_owned();
        let stem = name
            .strip_suffix(hash)
            .map_or(name.as_str(), |s| s.trim_end_matches('-'))
            .to_owned();
        let mt = ent
            .metadata()
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(SystemTime::UNIX_EPOCH).ok())
            .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX));
        fp_mtime_by_hash.insert(hash_owned.clone(), mt);
        if now_secs.saturating_sub(mt) <= active_window_secs {
            active.insert(hash_owned.clone());
        }
        latest_by_crate
            .entry(stem)
            .and_modify(|cur| {
                if mt > cur.0 {
                    *cur = (mt, hash_owned.clone());
                }
            })
            .or_insert((mt, hash_owned));
    }
    for (_, hash) in latest_by_crate.into_values() {
        active.insert(hash);
    }
    (active, fp_mtime_by_hash)
}

fn is_protected_top_level_binary(name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    low.ends_with(".exe") || low.ends_with(".dll")
}

/// Surgically prune stale artifacts in a Cargo `target` / bucket directory.
pub fn prune_cargo_target_native(
    policy: &Policy,
    target_root: &Path,
    opts: NativeCargoPruneOpts,
) -> Result<NativeCargoPruneReport> {
    let mut rep = NativeCargoPruneReport {
        dry_run: opts.dry_run,
        ..Default::default()
    };
    if !target_root.is_dir() || policy.ensure_unprotected(target_root).is_err() {
        return Ok(rep);
    }
    let before_bytes = get_dir_stats_kernel_simple(target_root, true).physical_bytes;
    let cap_bytes = opts.cap_mb.saturating_mul(1_048_576);
    if !opts.force_age_prune && cap_bytes > 0 && before_bytes <= cap_bytes {
        return Ok(rep);
    }

    let now_secs = Utc::now().timestamp();
    let cutoff_secs = now_secs.saturating_sub((opts.max_age_days.max(1) as i64) * 86_400);
    let active_window_secs = 2 * 86_400; // keep all hashes touched in last 48h as warm

    let profile_dirs = collect_cargo_profile_dirs(target_root);
    rep.profiles_scanned = profile_dirs.len();
    let mut candidates: Vec<PrunableEntry> = Vec::new();
    let keep_inc = opts.keep_incremental_sessions.max(1);

    for prof in &profile_dirs {
        let fp_dir = prof.join(".fingerprint");
        let (active_hashes, fp_mtimes) = if fp_dir.is_dir() {
            collect_active_fingerprint_hashes(&fp_dir, active_window_secs, now_secs)
        } else {
            (FastHashSet::default(), FastHashMap::default())
        };
        rep.protected_hashes += active_hashes.len();

        // 1. Redundant per-crate incremental sessions
        let incr_dir = prof.join("incremental");
        if incr_dir.is_dir() {
            let mut by_crate: FastHashMap<String, Vec<(i64, PathBuf)>> = FastHashMap::default();
            if let Ok(rd) = fs::read_dir(&incr_dir) {
                for ent in rd.flatten() {
                    let p = ent.path();
                    if !ent.file_type().is_ok_and(|t| t.is_dir() && !t.is_symlink()) {
                        continue;
                    }
                    let nm = ent.file_name().to_string_lossy().into_owned();
                    let stem = nm
                        .rsplit_once('-')
                        .map_or(nm.as_str(), |(s, _)| s)
                        .to_owned();
                    let mt = ent.metadata().ok().map_or(0, |m| entry_mtime_secs(&p, &m));
                    by_crate.entry(stem).or_default().push((mt, p));
                }
            }
            for mut list in by_crate.into_values() {
                list.sort_unstable_by_key(|a| std::cmp::Reverse(a.0));
                for (mt, p) in list.into_iter().skip(keep_inc) {
                    if opts.force_age_prune && mt > cutoff_secs && cap_bytes == 0 {
                        continue;
                    }
                    let bytes = dir_entry_size(&p, true);
                    candidates.push(PrunableEntry {
                        path: p,
                        is_dir: true,
                        mtime_secs: mt,
                        bytes,
                        priority: 0,
                    });
                }
            }
        }

        // 2. Unreferenced `.fingerprint`, `deps`, and `build` sub-artifacts
        for (sub_name, dirs_only) in [(".fingerprint", true), ("build", true), ("deps", false)] {
            let sub_dir = prof.join(sub_name);
            let Ok(rd) = fs::read_dir(&sub_dir) else {
                continue;
            };
            for ent in rd.flatten() {
                let p = ent.path();
                let Ok(ft) = ent.file_type() else {
                    continue;
                };
                if ft.is_symlink() || (dirs_only && !ft.is_dir()) {
                    continue;
                }
                let nm = ent.file_name().to_string_lossy().into_owned();
                if opts.preserve_binaries && !ft.is_dir() && is_protected_top_level_binary(&nm) {
                    continue;
                }
                let own_mt = ent.metadata().ok().map_or(0, |m| entry_mtime_secs(&p, &m));
                let hash_opt = extract_cargo_metadata_hash(&nm);
                let mt = hash_opt
                    .and_then(|h| fp_mtimes.get(h).copied())
                    .map_or(own_mt, |fp_mt| own_mt.min(fp_mt));
                let is_active = hash_opt.is_some_and(|h| active_hashes.contains(h));
                let aged = mt < cutoff_secs;
                if is_active && !(opts.force_age_prune && aged) {
                    continue;
                }
                let bytes = dir_entry_size(&p, ft.is_dir());
                if bytes == 0 && sub_name != ".fingerprint" {
                    continue;
                }
                candidates.push(PrunableEntry {
                    path: p,
                    is_dir: ft.is_dir(),
                    mtime_secs: mt,
                    bytes,
                    priority: if is_active { 3 } else { 1 },
                });
            }
        }

        // 3. Stale `examples/` & `doc/` artifacts when aged or trimming to cap
        for doc_sub in ["examples", "doc"] {
            let dp = prof.join(doc_sub);
            if dp.is_dir() {
                let mt = fs::symlink_metadata(&dp)
                    .ok()
                    .map_or(0, |m| entry_mtime_secs(&dp, &m));
                if mt < cutoff_secs || (cap_bytes > 0 && before_bytes > cap_bytes) {
                    let bytes = dir_entry_size(&dp, true);
                    if bytes > 0 {
                        candidates.push(PrunableEntry {
                            path: dp,
                            is_dir: true,
                            mtime_secs: mt,
                            bytes,
                            priority: 2,
                        });
                    }
                }
            }
        }
    }

    // 4. Stale `tmp/` inside target root
    let tmp_dir = target_root.join("tmp");
    if tmp_dir.is_dir() {
        if let Ok(rd) = fs::read_dir(&tmp_dir) {
            for ent in rd.flatten() {
                let p = ent.path();
                if ent.file_type().is_ok_and(|t| t.is_symlink()) {
                    continue;
                }
                let mt = ent.metadata().ok().map_or(0, |m| entry_mtime_secs(&p, &m));
                if mt < cutoff_secs {
                    let is_d = p.is_dir();
                    let bytes = dir_entry_size(&p, is_d);
                    candidates.push(PrunableEntry {
                        path: p,
                        is_dir: is_d,
                        mtime_secs: mt,
                        bytes,
                        priority: 0,
                    });
                }
            }
        }
    }

    candidates.sort_unstable_by(|a, b| {
        a.priority
            .cmp(&b.priority)
            .then_with(|| a.mtime_secs.cmp(&b.mtime_secs))
    });

    let need_reclaim = if opts.force_age_prune {
        u64::MAX
    } else if cap_bytes > 0 {
        before_bytes.saturating_sub(cap_bytes)
    } else {
        u64::MAX
    };

    for item in candidates {
        if !opts.force_age_prune && rep.reclaimed_bytes >= need_reclaim {
            break;
        }
        if opts.force_age_prune && item.priority > 0 && item.mtime_secs >= cutoff_secs {
            continue;
        }
        if opts.dry_run {
            rep.reclaimed_bytes = rep.reclaimed_bytes.saturating_add(item.bytes);
            rep.pruned_entries += 1;
            if rep.sample_pruned_paths.len() < 12 {
                rep.sample_pruned_paths
                    .push(item.path.display().to_string());
            }
            continue;
        }
        if policy.ensure_unprotected(&item.path).is_err() {
            continue;
        }
        let ok = if item.is_dir {
            remove_tree_safe(policy, &item.path, false).is_ok()
        } else {
            fs::remove_file(&item.path).is_ok()
        };
        if ok {
            rep.reclaimed_bytes = rep.reclaimed_bytes.saturating_add(item.bytes);
            rep.pruned_entries += 1;
            if rep.sample_pruned_paths.len() < 12 {
                rep.sample_pruned_paths
                    .push(item.path.display().to_string());
            }
        }
    }
    let _ = DateTime::<Utc>::UNIX_EPOCH;
    Ok(rep)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_cargo_metadata_hash_parses_standard_names() {
        assert_eq!(
            extract_cargo_metadata_hash("libserde-0123456789abcdef.rlib"),
            Some("0123456789abcdef")
        );
        assert_eq!(
            extract_cargo_metadata_hash("my_crate-fedcba9876543210"),
            Some("fedcba9876543210")
        );
        assert_eq!(extract_cargo_metadata_hash("maint.exe"), None);
    }

    #[test]
    fn native_cargo_pruner_drops_unreferenced_stale_deps_and_keeps_active_exe() {
        let Ok(td) = tempfile::tempdir() else { return };
        let tgt = td.path().join("target");
        let prof = tgt.join("x86_64-pc-windows-msvc").join("release");
        let fp_new = prof.join(".fingerprint").join("app-1111222233334444");
        let fp_old = prof.join(".fingerprint").join("app-aaaa0000bbbb1111");
        let deps = prof.join("deps");
        let incr_old = prof.join("incremental").join("app-old00001");
        let incr_new = prof.join("incremental").join("app-new00002");
        assert!(fs::create_dir_all(&fp_new).is_ok());
        assert!(fs::create_dir_all(&fp_old).is_ok());
        assert!(fs::create_dir_all(&deps).is_ok());
        assert!(fs::create_dir_all(&incr_old).is_ok());
        assert!(fs::create_dir_all(&incr_new).is_ok());

        let old_dep = deps.join("libapp-aaaa0000bbbb1111.rlib");
        let new_dep = deps.join("libapp-1111222233334444.rlib");
        let exe_p = prof.join("app.exe");
        assert!(fs::write(&old_dep, vec![0x41u8; 64 * 1024]).is_ok());
        assert!(fs::write(&new_dep, vec![0x42u8; 32 * 1024]).is_ok());
        assert!(fs::write(&exe_p, b"MZ-active-binary").is_ok());
        assert!(fs::write(incr_old.join("state.bin"), vec![0x11u8; 16 * 1024]).is_ok());
        assert!(fs::write(incr_new.join("state.bin"), vec![0x22u8; 16 * 1024]).is_ok());

        let old_time = SystemTime::now() - std::time::Duration::from_secs(10 * 86_400);
        let _ = maint_win32::set_dir_modified(&fp_old, old_time);
        let _ = maint_win32::set_dir_modified(&incr_old, old_time);

        let pol = Policy::default();
        let rep = prune_cargo_target_native(
            &pol,
            &tgt,
            NativeCargoPruneOpts {
                cap_mb: 0,
                max_age_days: 5,
                force_age_prune: true,
                preserve_binaries: true,
                keep_incremental_sessions: 1,
                dry_run: false,
            },
        );
        assert!(rep.is_ok());
        if let Ok(r) = rep {
            assert!(r.pruned_entries >= 2);
            assert!(r.reclaimed_bytes > 0);
        }
        assert!(exe_p.is_file(), "active executable must be preserved");
        assert!(new_dep.is_file(), "active dep must be preserved");
        assert!(!old_dep.exists(), "stale unreferenced dep must be pruned");
        assert!(!fp_old.exists(), "stale fingerprint dir must be pruned");
        assert!(incr_new.is_dir(), "newest incremental session must remain");
        assert!(
            !incr_old.exists(),
            "older incremental session must be pruned"
        );
    }
}
