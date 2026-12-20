use super::health_probe::MAX_WATCH_FILES;
use crate::os_env::hidden_command;
use maint_core::config::{CompanionWatchReloadCfg, expand_env_vars};
use maint_core::network_stacks::{NetworkProcessAliasSpec, ResolvedCompanionNetwork};
use maint_core::sync::sha256_hex_file;
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::UNIX_EPOCH;

/// Bounded fingerprint snapshot for declarative source/config hot-reload watchers.
#[derive(Debug, Clone, Default)]
pub struct WatchTreeSnapshot {
    pub file_count: usize,
    pub fingerprint: u64,
    pub json_files: Vec<PathBuf>,
}

/// Snapshot tracked files under `cfg.watch_paths` while skipping ignored build/cache directories.
#[must_use]
pub fn snapshot_watch_tree(cfg: &CompanionWatchReloadCfg) -> WatchTreeSnapshot {
    let exts: Vec<&str> = cfg
        .include_extensions
        .iter()
        .filter_map(|e| {
            let trimmed = e.trim().trim_start_matches('.');
            (!trimmed.is_empty()).then_some(trimmed)
        })
        .collect();
    let ignore: Vec<&str> = cfg
        .ignore_dirs
        .iter()
        .map(|d| d.trim())
        .filter(|d| !d.is_empty())
        .collect();

    let mut entries: Vec<(String, u64, u128, PathBuf)> = Vec::new();
    let mut stack: Vec<PathBuf> = Vec::new();
    for raw in &cfg.watch_paths {
        let expanded = expand_env_vars(raw.trim());
        if expanded.is_empty() || expanded.contains("..") {
            continue;
        }
        let p = PathBuf::from(expanded);
        if p.is_file() {
            if let Ok(meta) = std::fs::metadata(&p) {
                let mtime_ns = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map_or(0_u128, |d| d.as_nanos());
                entries.push((p.to_string_lossy().into_owned(), meta.len(), mtime_ns, p));
            }
        } else if p.is_dir() {
            stack.push(p);
        }
    }

    while let Some(dir) = stack.pop() {
        if entries.len() >= MAX_WATCH_FILES {
            break;
        }
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for ent in rd.flatten() {
            if entries.len() >= MAX_WATCH_FILES {
                break;
            }
            let p = ent.path();
            let Ok(ft) = ent.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                if let Some(name) = p.file_name().and_then(|s| s.to_str())
                    && ignore.iter().any(|d| d.eq_ignore_ascii_case(name))
                {
                    continue;
                }
                stack.push(p);
                continue;
            }
            if !ft.is_file() {
                continue;
            }
            let ext_match = exts.is_empty()
                || p.extension()
                    .and_then(|s| s.to_str())
                    .is_some_and(|e| exts.iter().any(|want| e.eq_ignore_ascii_case(want)));
            if !ext_match {
                continue;
            }
            if let Ok(meta) = ent.metadata() {
                let mtime_ns = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map_or(0_u128, |d| d.as_nanos());
                entries.push((p.to_string_lossy().into_owned(), meta.len(), mtime_ns, p));
            }
        }
    }

    entries.sort_unstable_by(|a, b| a.0.cmp(&b.0));
    entries.dedup_by(|a, b| a.0 == b.0);
    let total_files = entries.len();
    let mut hash: u64 = maint_primitives::FNV1A_OFFSET_BASIS;
    let mut json_files = Vec::new();
    for (path_s, len, mt, pb) in entries {
        hash = maint_primitives::fnv1a64_update(hash, path_s.as_bytes());
        hash = maint_primitives::fnv1a64_update(hash, &len.to_le_bytes());
        hash = maint_primitives::fnv1a64_update(hash, &mt.to_le_bytes());
        if pb
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("json"))
        {
            json_files.push(pb);
        }
    }

    WatchTreeSnapshot {
        file_count: total_files,
        fingerprint: hash,
        json_files,
    }
}

/// Validate tracked `.json` files in pure Rust before triggering companion reload.
pub fn validate_json_watch_files(files: &[PathBuf]) -> std::result::Result<usize, String> {
    let mut checked = 0usize;
    for path in files {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| format!("open {} failed: {e}", path.display()))?;
        serde_json::from_str::<Value>(maint_core::strip_utf8_bom(&raw))
            .map_err(|e| format!("invalid JSON {}: {e}", path.display()))?;
        checked += 1;
    }
    Ok(checked)
}

/// Split CLI arguments while respecting double/single quoted spans without shell interpolation.
#[must_use]
pub fn split_cli_args(raw: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut in_token = false;

    for ch in raw.chars() {
        match quote {
            Some(q) if ch == q => {
                quote = None;
            }
            Some(_) => {
                cur.push(ch);
            }
            None if ch == '"' || ch == '\'' => {
                quote = Some(ch);
                in_token = true;
            }
            None if ch.is_whitespace() => {
                if in_token {
                    args.push(std::mem::take(&mut cur));
                    in_token = false;
                }
            }
            None => {
                cur.push(ch);
                in_token = true;
            }
        }
    }
    if in_token {
        args.push(cur);
    }
    args
}

/// Explicit environment overrides applied when spawning a companion process.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CompanionSpawnEnv {
    pub unset_vars: Vec<String>,
    pub set_vars: BTreeMap<String, String>,
}

impl CompanionSpawnEnv {
    #[must_use]
    pub fn from_resolved_network(net: Option<&ResolvedCompanionNetwork>) -> Self {
        match net {
            Some(n) => Self {
                unset_vars: n.unset_vars.clone(),
                set_vars: n.set_vars.clone(),
            },
            None => Self::default(),
        }
    }
}

pub use maint_core::platform_dto::ProcessAliasSyncItem;

/// Ensure isolated executable aliases exist and match `source_exe` content SHA-256
/// (using NTFS hardlink first, falling back to atomic cross-volume copy).
#[must_use]
pub fn ensure_process_aliases(
    aliases: &[NetworkProcessAliasSpec],
    dry_run: bool,
) -> Vec<ProcessAliasSyncItem> {
    let mut out = Vec::with_capacity(aliases.len());
    for raw in aliases {
        let src_s = expand_env_vars(raw.source_exe.trim());
        let dst_s = expand_env_vars(raw.alias_exe.trim());
        let src = PathBuf::from(&src_s);
        let dst = PathBuf::from(&dst_s);
        if src_s.is_empty() || dst_s.is_empty() || src_s.contains("..") || dst_s.contains("..") {
            out.push(ProcessAliasSyncItem {
                source_exe: src_s,
                alias_exe: dst_s,
                action: "invalid".to_owned(),
                error: Some("invalid source_exe or alias_exe path".to_owned()),
            });
            continue;
        }
        if !src.is_file() {
            out.push(ProcessAliasSyncItem {
                source_exe: src_s,
                alias_exe: dst_s,
                action: "missing_source".to_owned(),
                error: Some("source executable does not exist".to_owned()),
            });
            continue;
        }
        let Ok((src_hash, _)) = sha256_hex_file(&src) else {
            out.push(ProcessAliasSyncItem {
                source_exe: src_s,
                alias_exe: dst_s,
                action: "hash_error".to_owned(),
                error: Some("failed to hash source executable".to_owned()),
            });
            continue;
        };
        if dst.is_file()
            && let Ok((dst_hash, _)) = sha256_hex_file(&dst)
            && dst_hash == src_hash
        {
            out.push(ProcessAliasSyncItem {
                source_exe: src_s,
                alias_exe: dst_s,
                action: "in_sync".to_owned(),
                error: None,
            });
            continue;
        }
        if dry_run {
            out.push(ProcessAliasSyncItem {
                source_exe: src_s,
                alias_exe: dst_s,
                action: "would_sync".to_owned(),
                error: None,
            });
            continue;
        }
        if let Some(parent) = dst.parent()
            && let Err(e) = std::fs::create_dir_all(parent)
        {
            out.push(ProcessAliasSyncItem {
                source_exe: src_s,
                alias_exe: dst_s,
                action: "error".to_owned(),
                error: Some(format!("create alias dir failed: {e}")),
            });
            continue;
        }
        let tmp_name = format!(
            ".{}.maint-alias.tmp",
            dst.file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("alias.exe")
        );
        let tmp_dst = dst.with_file_name(tmp_name);
        let _ = std::fs::remove_file(&tmp_dst);
        let (method, stage_res) = match std::fs::hard_link(&src, &tmp_dst) {
            Ok(()) => ("hardlink", Ok(())),
            Err(_) => ("copy", std::fs::copy(&src, &tmp_dst).map(|_| ())),
        };
        if let Err(e) = stage_res {
            let _ = std::fs::remove_file(&tmp_dst);
            out.push(ProcessAliasSyncItem {
                source_exe: src_s,
                alias_exe: dst_s,
                action: "error".to_owned(),
                error: Some(format!("stage alias failed ({method}): {e}")),
            });
            continue;
        }
        if let Err(e) = std::fs::rename(&tmp_dst, &dst) {
            let _ = std::fs::remove_file(&tmp_dst);
            out.push(ProcessAliasSyncItem {
                source_exe: src_s,
                alias_exe: dst_s,
                action: "locked_or_error".to_owned(),
                error: Some(format!("replace alias failed (running?): {e}")),
            });
            continue;
        }
        out.push(ProcessAliasSyncItem {
            source_exe: src_s,
            alias_exe: dst_s,
            action: format!("synced_{method}"),
            error: None,
        });
    }
    out
}

/// Spawn companion start/stop command completely windowless (`CREATE_NO_WINDOW`) and return exit code.
pub fn exec_companion_command(
    raw_cmd: &str,
    raw_args: &str,
    raw_work_dir: &str,
) -> std::io::Result<i32> {
    exec_companion_command_with_env(
        raw_cmd,
        raw_args,
        raw_work_dir,
        &CompanionSpawnEnv::default(),
    )
}

/// Spawn companion command windowless (`CREATE_NO_WINDOW`) with explicit environment mutations.
pub fn exec_companion_command_with_env(
    raw_cmd: &str,
    raw_args: &str,
    raw_work_dir: &str,
    env_cfg: &CompanionSpawnEnv,
) -> std::io::Result<i32> {
    let cmd_str = expand_env_vars(raw_cmd.trim());
    if cmd_str.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "empty companion command",
        ));
    }
    let expanded_args = expand_env_vars(raw_args.trim());
    let arg_vec = split_cli_args(&expanded_args);
    let mut cmd = hidden_command(&cmd_str);
    for k in &env_cfg.unset_vars {
        cmd.env_remove(k);
    }
    for (k, v) in &env_cfg.set_vars {
        cmd.env(k, v);
    }
    if !raw_work_dir.trim().is_empty() {
        let wd = expand_env_vars(raw_work_dir.trim());
        if Path::new(&wd).is_dir() {
            cmd.current_dir(wd);
        }
    }
    cmd.args(&arg_vec)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let st = cmd.status()?;
    Ok(st.code().unwrap_or(1))
}
