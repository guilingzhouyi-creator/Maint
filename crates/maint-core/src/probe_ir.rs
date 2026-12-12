//! Generic intermediate representation (IR) and projection traits for rule/probe evaluation.

use crate::error::{MaintError, Result};
use crate::pal::{ClockPort, FileSystemPort};
use crate::pool::global_regex_pool;
use crate::rules::{
    eval_aged_entries, eval_keep_newest_subdirs, eval_versioned_subdirs, eval_zombie_empty_dirs,
    glob_match_ci, resolve_origin_path, HostPathEnv, PathOriginSpec, RuleMatcherSpec,
};
use crate::utc_time::{TimeDelta, UtcTimestamp};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::Instant;

/// Single matched directory/file entry emitted by a probe pass.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct MatchedLeaf {
    pub path: String,
    pub is_dir: bool,
    pub logical_bytes: u64,
    pub physical_bytes: u64,
    pub age_days: f64,
}

/// OS-agnostic evaluation snapshot shared across audit findings, AutoGC candidates, clean plans, and MCP probes.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProbeEvaluation {
    pub resolved_path: Option<String>,
    pub exists: bool,
    pub is_dir: bool,
    pub is_protected: bool,
    pub total_bytes: u64,
    pub matched_logical_bytes: u64,
    pub matched_physical_bytes: u64,
    pub hardlink_dedup_saved_bytes: u64,
    pub hit_count: usize,
    pub skipped_protected: usize,
    pub sample_targets: Vec<MatchedLeaf>,
    pub victim_paths: Vec<String>,
    pub eval_ms: u64,
}

/// Generic projection contract mapping an evaluated [`ProbeEvaluation`] + contextual metadata into a domain DTO.
pub trait ProbeProjection<C> {
    type Output;
    fn project(&self, eval: &ProbeEvaluation, ctx: &C) -> Self::Output;
}

/// Port trait implemented by concrete host/sandbox evaluators (Win32 kernel or pure PAL mock).
pub trait RuleEvaluatorPort {
    fn evaluate_rule(
        &self,
        origin: Option<&PathOriginSpec>,
        matcher: &RuleMatcherSpec,
        env: &HostPathEnv,
        is_protected: &dyn Fn(&Path) -> bool,
    ) -> Result<ProbeEvaluation>;
}

fn dir_logical_size_pal(fs: &dyn FileSystemPort, dir: &Path) -> u64 {
    const MAX_PAL_DEPTH: usize = 256;
    let mut tot = 0u64;
    let mut stack: Vec<(PathBuf, usize)> = vec![(dir.to_path_buf(), 0)];
    while let Some((cur, depth)) = stack.pop() {
        let Ok(entries) = fs.read_dir_entries(&cur) else {
            continue;
        };
        for ent in entries {
            if ent.is_dir {
                if depth < MAX_PAL_DEPTH {
                    stack.push((cur.join(&ent.name), depth + 1));
                }
            } else {
                tot = tot.saturating_add(ent.size_bytes);
            }
        }
    }
    tot
}

fn entry_age_days(now: UtcTimestamp, modified: UtcTimestamp) -> f64 {
    let secs = (now - modified).num_seconds().max(0) as f64;
    (secs / 86_400.0 * 10.0).round() / 10.0
}

struct AgedLogsEvalCtx<'a> {
    fs: &'a dyn FileSystemPort,
    now: UtcTimestamp,
    dir: &'a Path,
    extensions: &'a [String],
    min_size_bytes: u64,
    min_age_days: u32,
    exclude_rx: Option<&'a crate::pool::CompiledRegex>,
    is_protected: &'a dyn Fn(&Path) -> bool,
}

fn eval_aged_logs_and_backups_pal(ctx: AgedLogsEvalCtx<'_>, out: &mut ProbeEvaluation) {
    let AgedLogsEvalCtx {
        fs,
        now,
        dir,
        extensions,
        min_size_bytes,
        min_age_days,
        exclude_rx,
        is_protected,
    } = ctx;
    let cutoff = now - TimeDelta::days(i64::from(min_age_days));
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let Ok(entries) = fs.read_dir_entries(&cur) else {
            continue;
        };
        for ent in entries {
            let p = cur.join(&ent.name);
            if is_protected(&p) {
                out.skipped_protected += 1;
                continue;
            }
            if ent.is_dir {
                stack.push(p);
                continue;
            }
            out.total_bytes = out.total_bytes.saturating_add(ent.size_bytes);
            if ent.size_bytes < min_size_bytes || ent.modified_utc >= cutoff {
                continue;
            }
            let norm_name = p.to_string_lossy();
            if exclude_rx.is_some_and(|rx| rx.is_match(&norm_name)) {
                continue;
            }
            let ext_ok = Path::new(&ent.name)
                .extension()
                .and_then(|s| s.to_str())
                .is_some_and(|ext| {
                    extensions
                        .iter()
                        .any(|want| want.trim_start_matches('.').eq_ignore_ascii_case(ext))
                });
            if !ext_ok {
                continue;
            }
            out.matched_logical_bytes = out.matched_logical_bytes.saturating_add(ent.size_bytes);
            out.matched_physical_bytes = out.matched_physical_bytes.saturating_add(ent.size_bytes);
            out.hit_count += 1;
            let p_str = p.display().to_string();
            if out.sample_targets.len() < 10 {
                out.sample_targets.push(MatchedLeaf {
                    path: p_str.clone(),
                    is_dir: false,
                    logical_bytes: ent.size_bytes,
                    physical_bytes: ent.size_bytes,
                    age_days: entry_age_days(now, ent.modified_utc),
                });
            }
            out.victim_paths.push(p_str);
        }
    }
}

struct GlobFilesEvalCtx<'a> {
    fs: &'a dyn FileSystemPort,
    now: UtcTimestamp,
    dir: &'a Path,
    patterns: &'a [String],
    exclude_patterns: &'a [String],
    min_age_days: u32,
    recursive: bool,
    is_protected: &'a dyn Fn(&Path) -> bool,
}

fn eval_glob_files_pal(ctx: GlobFilesEvalCtx<'_>, out: &mut ProbeEvaluation) {
    let GlobFilesEvalCtx {
        fs,
        now,
        dir,
        patterns,
        exclude_patterns,
        min_age_days,
        recursive,
        is_protected,
    } = ctx;
    let cutoff = now - TimeDelta::days(i64::from(min_age_days));
    let mut stack = vec![dir.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let Ok(entries) = fs.read_dir_entries(&cur) else {
            continue;
        };
        for ent in entries {
            let p = cur.join(&ent.name);
            if is_protected(&p) {
                out.skipped_protected += 1;
                continue;
            }
            if ent.is_dir {
                if recursive {
                    stack.push(p);
                }
                continue;
            }
            out.total_bytes = out.total_bytes.saturating_add(ent.size_bytes);
            if min_age_days > 0 && ent.modified_utc >= cutoff {
                continue;
            }
            if !patterns.iter().any(|pat| glob_match_ci(pat, &ent.name)) {
                continue;
            }
            if exclude_patterns
                .iter()
                .any(|excl| glob_match_ci(excl, &ent.name))
            {
                continue;
            }
            out.matched_logical_bytes = out.matched_logical_bytes.saturating_add(ent.size_bytes);
            out.matched_physical_bytes = out.matched_physical_bytes.saturating_add(ent.size_bytes);
            out.hit_count += 1;
            let p_str = p.display().to_string();
            if out.sample_targets.len() < 10 {
                out.sample_targets.push(MatchedLeaf {
                    path: p_str.clone(),
                    is_dir: false,
                    logical_bytes: ent.size_bytes,
                    physical_bytes: ent.size_bytes,
                    age_days: entry_age_days(now, ent.modified_utc),
                });
            }
            out.victim_paths.push(p_str);
        }
    }
}

/// Execution options controlling whether optional expensive rollups are computed.
#[derive(Debug, Clone, Copy)]
pub struct RuleEvalOpts {
    pub compute_total_bytes: bool,
    pub compute_victim_sizes: bool,
}

impl Default for RuleEvalOpts {
    fn default() -> Self {
        Self {
            compute_total_bytes: true,
            compute_victim_sizes: true,
        }
    }
}

/// Evaluate any declarative [`PathOriginSpec`] + [`RuleMatcherSpec`] via PAL without mutating disk state.
pub fn evaluate_rule_matcher_pure(
    fs: &dyn FileSystemPort,
    clock: &dyn ClockPort,
    origin: Option<&PathOriginSpec>,
    matcher: &RuleMatcherSpec,
    env: &HostPathEnv,
    is_protected: &dyn Fn(&Path) -> bool,
) -> Result<ProbeEvaluation> {
    evaluate_rule_matcher_pure_with_opts(
        fs,
        clock,
        origin,
        matcher,
        env,
        is_protected,
        RuleEvalOpts::default(),
    )
}

/// Evaluate any declarative [`PathOriginSpec`] + [`RuleMatcherSpec`] via PAL with configurable walk options.
pub fn evaluate_rule_matcher_pure_with_opts(
    fs: &dyn FileSystemPort,
    clock: &dyn ClockPort,
    origin: Option<&PathOriginSpec>,
    matcher: &RuleMatcherSpec,
    env: &HostPathEnv,
    is_protected: &dyn Fn(&Path) -> bool,
    opts: RuleEvalOpts,
) -> Result<ProbeEvaluation> {
    let sw = Instant::now();
    let mut eval = ProbeEvaluation::default();
    let Some(ori) = origin else {
        eval.eval_ms = sw.elapsed().as_millis() as u64;
        return Ok(eval);
    };
    let Some(resolved) = resolve_origin_path(ori, env) else {
        eval.eval_ms = sw.elapsed().as_millis() as u64;
        return Ok(eval);
    };
    eval.resolved_path = Some(resolved.display().to_string());
    eval.is_protected = is_protected(&resolved);
    eval.exists = fs.exists(&resolved);
    eval.is_dir = fs.is_dir(&resolved);
    if !eval.exists {
        eval.eval_ms = sw.elapsed().as_millis() as u64;
        return Ok(eval);
    }
    if eval.is_protected {
        eval.skipped_protected += 1;
        eval.eval_ms = sw.elapsed().as_millis() as u64;
        return Ok(eval);
    }

    let now = clock.now_utc();
    match matcher {
        RuleMatcherSpec::DirSize => {
            let sz = if eval.is_dir {
                dir_logical_size_pal(fs, &resolved)
            } else {
                0
            };
            eval.total_bytes = sz;
            eval.matched_logical_bytes = sz;
            eval.matched_physical_bytes = sz;
            eval.hit_count = usize::from(sz > 0);
            if sz > 0 {
                let p_str = resolved.display().to_string();
                eval.sample_targets.push(MatchedLeaf {
                    path: p_str.clone(),
                    is_dir: eval.is_dir,
                    logical_bytes: sz,
                    physical_bytes: sz,
                    age_days: 0.0,
                });
                eval.victim_paths.push(p_str);
            }
        }
        RuleMatcherSpec::AgedEntries {
            min_age_days,
            exclude_regex,
            ..
        } => {
            if !eval.is_dir {
                return Err(MaintError::InvalidConfig(format!(
                    "AgedEntries target is not a directory: {}",
                    resolved.display()
                )));
            }
            let rx_opt = if exclude_regex.trim().is_empty() {
                None
            } else {
                Some(global_regex_pool().get_or_compile(exclude_regex)?)
            };
            let hits = eval_aged_entries(fs, clock, &resolved, *min_age_days, rx_opt.as_ref());
            if opts.compute_total_bytes {
                eval.total_bytes = dir_logical_size_pal(fs, &resolved);
            }
            for h in hits {
                let child = resolved.join(&h.name);
                if is_protected(&child) {
                    eval.skipped_protected += 1;
                    continue;
                }
                let (sz, phys) = if h.is_dir {
                    let ds = if opts.compute_victim_sizes {
                        dir_logical_size_pal(fs, &child)
                    } else {
                        0
                    };
                    (ds, ds)
                } else {
                    (h.size_bytes, h.physical_bytes.unwrap_or(h.size_bytes))
                };
                eval.matched_logical_bytes = eval.matched_logical_bytes.saturating_add(sz);
                eval.matched_physical_bytes = eval.matched_physical_bytes.saturating_add(phys);
                eval.hit_count += 1;
                let p_str = child.display().to_string();
                if eval.sample_targets.len() < 10 {
                    eval.sample_targets.push(MatchedLeaf {
                        path: p_str.clone(),
                        is_dir: h.is_dir,
                        logical_bytes: sz,
                        physical_bytes: phys,
                        age_days: entry_age_days(now, h.modified_utc),
                    });
                }
                eval.victim_paths.push(p_str);
            }
        }
        RuleMatcherSpec::KeepNewestSubdirs { keep } => {
            if eval.is_dir {
                let stale = eval_keep_newest_subdirs(fs, &resolved, *keep);
                if opts.compute_total_bytes {
                    eval.total_bytes = dir_logical_size_pal(fs, &resolved);
                }
                for h in stale {
                    let child = resolved.join(&h.name);
                    if is_protected(&child) {
                        eval.skipped_protected += 1;
                        continue;
                    }
                    let sz = if opts.compute_victim_sizes {
                        dir_logical_size_pal(fs, &child)
                    } else {
                        0
                    };
                    eval.matched_logical_bytes = eval.matched_logical_bytes.saturating_add(sz);
                    eval.matched_physical_bytes = eval.matched_physical_bytes.saturating_add(sz);
                    eval.hit_count += 1;
                    let p_str = child.display().to_string();
                    if eval.sample_targets.len() < 10 {
                        eval.sample_targets.push(MatchedLeaf {
                            path: p_str.clone(),
                            is_dir: true,
                            logical_bytes: sz,
                            physical_bytes: sz,
                            age_days: entry_age_days(now, h.modified_utc),
                        });
                    }
                    eval.victim_paths.push(p_str);
                }
            }
        }
        RuleMatcherSpec::VersionedSubdirs {
            regex,
            min_count,
            clean_obsolete,
            numeric_tail,
            ..
        } => {
            if eval.is_dir {
                let rx = global_regex_pool().get_or_compile(regex)?;
                let stale = eval_versioned_subdirs(fs, &resolved, &rx, *min_count, *numeric_tail);
                if opts.compute_total_bytes {
                    eval.total_bytes = dir_logical_size_pal(fs, &resolved);
                }
                for h in stale {
                    let child = resolved.join(&h.name);
                    if is_protected(&child) {
                        eval.skipped_protected += 1;
                        continue;
                    }
                    let sz = if opts.compute_victim_sizes {
                        dir_logical_size_pal(fs, &child)
                    } else {
                        0
                    };
                    eval.matched_logical_bytes = eval.matched_logical_bytes.saturating_add(sz);
                    eval.matched_physical_bytes = eval.matched_physical_bytes.saturating_add(sz);
                    eval.hit_count += 1;
                    let p_str = child.display().to_string();
                    if eval.sample_targets.len() < 10 {
                        eval.sample_targets.push(MatchedLeaf {
                            path: p_str.clone(),
                            is_dir: true,
                            logical_bytes: sz,
                            physical_bytes: sz,
                            age_days: entry_age_days(now, h.modified_utc),
                        });
                    }
                    eval.victim_paths.push(p_str);
                }
                if *clean_obsolete && fs.is_file(&resolved.join(".obsolete")) {
                    eval.matched_logical_bytes = eval.matched_logical_bytes.saturating_add(4096);
                    eval.matched_physical_bytes = eval.matched_physical_bytes.saturating_add(4096);
                }
            }
        }
        RuleMatcherSpec::ZombieEmptyDirs { min_age_hours } => {
            if eval.is_dir {
                let hits = eval_zombie_empty_dirs(fs, clock, &resolved, *min_age_hours, None);
                for h in hits {
                    let child = resolved.join(&h.name);
                    if is_protected(&child) {
                        eval.skipped_protected += 1;
                        continue;
                    }
                    eval.hit_count += 1;
                    eval.matched_logical_bytes = eval.matched_logical_bytes.saturating_add(4096);
                    eval.matched_physical_bytes = eval.matched_physical_bytes.saturating_add(4096);
                    let p_str = child.display().to_string();
                    if eval.sample_targets.len() < 10 {
                        eval.sample_targets.push(MatchedLeaf {
                            path: p_str.clone(),
                            is_dir: true,
                            logical_bytes: 0,
                            physical_bytes: 0,
                            age_days: entry_age_days(now, h.modified_utc),
                        });
                    }
                    eval.victim_paths.push(p_str);
                }
            }
        }
        RuleMatcherSpec::AgedLogsAndBackups {
            extensions,
            min_size_bytes,
            min_age_days,
            exclude_path_regex,
        } if eval.is_dir => {
            let rx_opt = if exclude_path_regex.trim().is_empty() {
                None
            } else {
                Some(global_regex_pool().get_or_compile(exclude_path_regex)?)
            };
            eval_aged_logs_and_backups_pal(
                AgedLogsEvalCtx {
                    fs,
                    now,
                    dir: &resolved,
                    extensions,
                    min_size_bytes: *min_size_bytes,
                    min_age_days: *min_age_days,
                    exclude_rx: rx_opt.as_ref(),
                    is_protected,
                },
                &mut eval,
            );
        }
        RuleMatcherSpec::GlobFiles {
            patterns,
            exclude_patterns,
            min_age_days,
            recursive,
        } if eval.is_dir => {
            eval_glob_files_pal(
                GlobFilesEvalCtx {
                    fs,
                    now,
                    dir: &resolved,
                    patterns,
                    exclude_patterns,
                    min_age_days: *min_age_days,
                    recursive: *recursive,
                    is_protected,
                },
                &mut eval,
            );
        }
        _ => {}
    }

    eval.eval_ms = sw.elapsed().as_millis() as u64;
    Ok(eval)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pal::testing::{FakeFileSystem, FixedClockPort};
    use crate::utc_time::CivilDate;

    #[test]
    fn aged_logs_and_backups_measures_only_matching_aged_extensions() {
        let now = CivilDate::from_ymd_opt(2026, 12, 2).and_then(|d| d.and_hms_utc(12, 0, 0, 0));
        let Some(now_dt) = now else { return };
        let fs = FakeFileSystem::new();
        fs.insert_dir_entry(
            Path::new(r"C:\TempLogs"),
            "old.log",
            false,
            4096,
            now_dt - TimeDelta::days(10),
        );
        fs.insert_dir_entry(
            Path::new(r"C:\TempLogs"),
            "fresh.log",
            false,
            10_000,
            now_dt - TimeDelta::days(1),
        );
        fs.insert_dir_entry(
            Path::new(r"C:\TempLogs"),
            "keep.dat",
            false,
            20_000,
            now_dt - TimeDelta::days(20),
        );
        let clock = FixedClockPort::new(now_dt);
        let env = HostPathEnv::default();
        let origin = PathOriginSpec::Absolute {
            path: r"C:\TempLogs".to_owned(),
        };
        let matcher = RuleMatcherSpec::AgedLogsAndBackups {
            extensions: vec!["log".to_owned()],
            min_size_bytes: 1024,
            min_age_days: 7,
            exclude_path_regex: String::new(),
        };
        let res =
            evaluate_rule_matcher_pure(&fs, &clock, Some(&origin), &matcher, &env, &|_| false);
        assert!(res.is_ok());
        if let Ok(ev) = res {
            assert_eq!(ev.hit_count, 1);
            assert_eq!(ev.matched_logical_bytes, 4096);
            assert_eq!(ev.total_bytes, 34_096);
        }

        fs.insert_dir_entry(
            Path::new(r"C:\TempLogs"),
            "sub",
            true,
            0,
            now_dt - TimeDelta::days(10),
        );
        fs.insert_dir_entry(
            Path::new(r"C:\TempLogs\sub"),
            "dump_01.dmp",
            false,
            8192,
            now_dt - TimeDelta::days(10),
        );
        fs.insert_dir_entry(
            Path::new(r"C:\TempLogs"),
            "keep_active.log",
            false,
            2048,
            now_dt - TimeDelta::days(10),
        );
        let glob_matcher = RuleMatcherSpec::GlobFiles {
            patterns: vec!["*.log".to_owned(), "*.dmp".to_owned()],
            exclude_patterns: vec!["keep_*".to_owned()],
            min_age_days: 7,
            recursive: true,
        };
        let Ok(gev) =
            evaluate_rule_matcher_pure(&fs, &clock, Some(&origin), &glob_matcher, &env, &|_| false)
        else {
            return;
        };
        assert_eq!(gev.hit_count, 2);
        assert_eq!(gev.matched_logical_bytes, 4096 + 8192);
    }
}
