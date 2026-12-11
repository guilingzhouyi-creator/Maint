use crate::net_stacks::{load_merged_network_stacks, resolve_policy_upstream_port};

#[derive(Debug, Clone)]
pub enum CompanionOp {
    Status {
        id: Option<String>,
        no_liveness: bool,
    },
    Register {
        spec_json: Option<String>,
        spec_file: Option<PathBuf>,
        user_scope: bool,
        optional: bool,
        owner: Option<String>,
        log_component: Option<String>,
    },
    Remove {
        id: String,
        user_scope: bool,
    },
    Logs {
        id: Option<String>,
        lines: usize,
        include_app_logs: bool,
        cluster_errors: bool,
        prune_app_logs: bool,
    },
    Pause {
        id: String,
        ttl_sec: u64,
        reason: Option<String>,
    },
    Resume {
        id: String,
    },
    Sync {
        id: Option<String>,
        wait_sec: u64,
        stop_if_dep_down: bool,
    },
    Stop {
        id: Option<String>,
    },
    Topology,
    CircuitReset {
        id: String,
    },
}
use maint_core::config::{CompanionSupervisorSpec, OutPaths, Policy};
use maint_core::network_stacks::{resolve_companion_network_env, NetworkStacksDoc};
use maint_core::third_party::{
    clear_companion_pause_flag, load_third_party_extensions, merge_user_extensions_into_policy,
    save_third_party_extensions, validate_third_party_safe_companion, write_companion_pause_flag,
};
use maint_win32::{
    ensure_process_aliases, exec_companion_command_with_env, probe_companion_health_in,
    probe_companion_health_with_liveness_in, write_third_party_component_log_file_only,
    CompanionLiveProbe, CompanionProbeContext, CompanionSpawnEnv, NamedMutex,
};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CompanionSyncRow {
    pub id: String,
    pub outcome: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub probe: CompanionLiveProbe,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CompanionLogTailRow {
    pub id: String,
    pub path: String,
    pub source: String,
    pub lines: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CompanionLogClusterRow {
    pub signature: String,
    pub count: usize,
    pub latest_sample: String,
}

#[derive(Debug, Clone, Serialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct AppLogPruneReport {
    pub scanned: usize,
    pub pruned: usize,
    pub reclaimed_bytes: u64,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CompanionReport {
    pub ok: bool,
    pub action: String,
    pub dry_run: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub persisted: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub storage_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hot_reload_signaled: Option<Value>,
    pub items: Vec<CompanionSyncRow>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub log_tails: Vec<CompanionLogTailRow>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub error_clusters: Vec<CompanionLogClusterRow>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prune_report: Option<AppLogPruneReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub topology: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub circuit_reset: Option<Value>,
}

impl CompanionReport {
    fn base(ok: bool, action: &str, dry_run: bool, items: Vec<CompanionSyncRow>) -> Self {
        Self {
            ok,
            action: action.to_owned(),
            dry_run,
            persisted: None,
            storage_path: None,
            hot_reload_signaled: None,
            items,
            log_tails: Vec::new(),
            error_clusters: Vec::new(),
            prune_report: None,
            topology: None,
            circuit_reset: None,
        }
    }
}

fn select_specs<'a>(
    specs: &'a [CompanionSupervisorSpec],
    id_filter: Option<&str>,
) -> Vec<&'a CompanionSupervisorSpec> {
    match id_filter.map(str::trim).filter(|s| !s.is_empty()) {
        Some(target) => specs
            .iter()
            .filter(|s| s.id.eq_ignore_ascii_case(target))
            .collect(),
        None => specs.iter().collect(),
    }
}

fn resolve_spawn_ctx_for_spec(
    spec: &CompanionSupervisorSpec,
    upstream_port: u16,
    stacks: &NetworkStacksDoc,
    dry_run: bool,
) -> CompanionSpawnEnv {
    let Some(stack_id) = spec
        .network_stack_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return CompanionSpawnEnv::default();
    };
    let resolved = resolve_companion_network_env(stack_id, upstream_port, stacks);
    if !dry_run {
        if let Some(ref net) = resolved {
            if !net.process_aliases.is_empty() {
                let _ = ensure_process_aliases(&net.process_aliases, false);
            }
        }
    }
    CompanionSpawnEnv::from_resolved_network(resolved.as_ref())
}

struct SyncOneOpts<'a> {
    ctx_probe: &'a CompanionProbeContext,
    out_dir: &'a Path,
    wait_sec: u64,
    stop_if_dep_down: bool,
    dry_run: bool,
    upstream_port: u16,
    stacks: &'a NetworkStacksDoc,
}

fn sync_one(spec: &CompanionSupervisorSpec, opts: &SyncOneOpts<'_>) -> CompanionSyncRow {
    let ctx_probe = opts.ctx_probe;
    let out_dir = opts.out_dir;
    let wait_sec = opts.wait_sec;
    let stop_if_dep_down = opts.stop_if_dep_down;
    let dry_run = opts.dry_run;
    let upstream_port = opts.upstream_port;
    let stacks = opts.stacks;
    let lock_name = format!(r"Local\MaintCompanionSync_{}", spec.id);
    let _guard = NamedMutex::acquire(&lock_name, 15_000).ok().flatten();

    let mut probe = probe_companion_health_in(Some(ctx_probe), spec, Some(out_dir));
    if !spec.enabled {
        return CompanionSyncRow {
            id: spec.id.clone(),
            outcome: "disabled".to_owned(),
            exit_code: None,
            error: None,
            probe,
        };
    }

    if wait_sec > 0 && !probe.dependency_up && !probe.paused {
        let deadline = Instant::now() + Duration::from_secs(wait_sec);
        while Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(1000));
            probe = probe_companion_health_in(None, spec, Some(out_dir));
            if probe.dependency_up || probe.paused {
                break;
            }
        }
    }

    if probe.paused {
        return CompanionSyncRow {
            id: spec.id.clone(),
            outcome: "paused".to_owned(),
            exit_code: None,
            error: None,
            probe,
        };
    }

    if probe.dependency_up {
        if probe.all_companions_up {
            return CompanionSyncRow {
                id: spec.id.clone(),
                outcome: "already_running".to_owned(),
                exit_code: None,
                error: None,
                probe,
            };
        }
        if dry_run {
            return CompanionSyncRow {
                id: spec.id.clone(),
                outcome: "would_start".to_owned(),
                exit_code: None,
                error: None,
                probe,
            };
        }
        let spawn_env = resolve_spawn_ctx_for_spec(spec, upstream_port, stacks, false);
        return match exec_companion_command_with_env(
            &spec.start_command,
            &spec.start_arguments,
            &spec.working_dir,
            &spawn_env,
        ) {
            Ok(code) => {
                let after = probe_companion_health_in(None, spec, Some(out_dir));
                CompanionSyncRow {
                    id: spec.id.clone(),
                    outcome: if code == 0 {
                        "started".to_owned()
                    } else {
                        "start_failed".to_owned()
                    },
                    exit_code: Some(code),
                    error: (code != 0).then(|| format!("start command exited with code {code}")),
                    probe: after,
                }
            }
            Err(e) => CompanionSyncRow {
                id: spec.id.clone(),
                outcome: "start_error".to_owned(),
                exit_code: None,
                error: Some(e.to_string()),
                probe,
            },
        };
    }

    if stop_if_dep_down && probe.any_companion_up && !spec.stop_command.trim().is_empty() {
        if dry_run {
            return CompanionSyncRow {
                id: spec.id.clone(),
                outcome: "would_stop_dep_down".to_owned(),
                exit_code: None,
                error: None,
                probe,
            };
        }
        let spawn_env = resolve_spawn_ctx_for_spec(spec, upstream_port, stacks, true);
        return match exec_companion_command_with_env(
            &spec.stop_command,
            &spec.stop_arguments,
            &spec.working_dir,
            &spawn_env,
        ) {
            Ok(code) => CompanionSyncRow {
                id: spec.id.clone(),
                outcome: if code == 0 {
                    "stopped_dep_down".to_owned()
                } else {
                    "stop_failed".to_owned()
                },
                exit_code: Some(code),
                error: (code != 0).then(|| format!("stop command exited with code {code}")),
                probe: probe_companion_health_in(None, spec, Some(out_dir)),
            },
            Err(e) => CompanionSyncRow {
                id: spec.id.clone(),
                outcome: "stop_error".to_owned(),
                exit_code: None,
                error: Some(e.to_string()),
                probe,
            },
        };
    }

    CompanionSyncRow {
        id: spec.id.clone(),
        outcome: "dependency_absent".to_owned(),
        exit_code: None,
        error: None,
        probe,
    }
}

fn signal_companion_reload(main_dir: &Path, policy: &Policy) -> Value {
    let (user_ok, sys_ok) = maint_win32::daemon_rt::signal_daemons_reload(policy);
    let _ = maint_core::config_plane::global_config_plane_pool().force_reload(main_dir);
    json!({ "user": user_ok, "sys": sys_ok })
}

fn effective_companions(out_dir: &Path, policy: &Policy) -> Vec<CompanionSupervisorSpec> {
    let mut eff = policy.clone();
    let doc = load_third_party_extensions(out_dir);
    let _ = merge_user_extensions_into_policy(&mut eff, &doc);
    eff.companion_supervisors
}

fn glob_name_matches(pattern: &str, name: &str) -> bool {
    let p_low = pattern.to_ascii_lowercase();
    let n_low = name.to_ascii_lowercase();
    if p_low == "*" || p_low == n_low {
        return true;
    }
    let parts: Vec<&str> = p_low.split('*').collect();
    if parts.len() == 1 {
        return n_low == p_low;
    }
    let mut rest = n_low.as_str();
    for (idx, part) in parts.iter().enumerate() {
        if part.is_empty() {
            continue;
        }
        if idx == 0 {
            if let Some(after) = rest.strip_prefix(part) {
                rest = after;
            } else {
                return false;
            }
        } else if idx + 1 == parts.len() {
            return rest.ends_with(part);
        } else if let Some(pos) = rest.find(part) {
            rest = &rest[pos + part.len()..];
        } else {
            return false;
        }
    }
    true
}

fn expand_safe_app_log_glob(pattern: &str) -> Vec<PathBuf> {
    let clean = pattern.trim();
    if clean.is_empty() || clean.contains("..") {
        return Vec::new();
    }
    let p = Path::new(clean);
    let Some(parent) = p.parent() else {
        return Vec::new();
    };
    let Some(file_pat) = p.file_name().and_then(|s| s.to_str()) else {
        return Vec::new();
    };
    let Ok(rd) = std::fs::read_dir(parent) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for ent in rd.flatten().take(128) {
        let ep = ent.path();
        if !ep.is_file() {
            continue;
        }
        if let Some(name) = ep.file_name().and_then(|s| s.to_str()) {
            if glob_name_matches(file_pat, name) {
                out.push(ep);
            }
        }
    }
    out.sort();
    out.truncate(8);
    out
}

fn read_redacted_tail(path: &Path, max_lines: usize, redact_user_paths: bool) -> Vec<String> {
    let Ok(f) = File::open(path) else {
        return Vec::new();
    };
    let cap = max_lines.clamp(1, 500);
    let mut ring: VecDeque<String> = VecDeque::with_capacity(cap);
    let reader = BufReader::new(f);
    for line in reader.lines().map_while(std::result::Result::ok) {
        if ring.len() >= cap {
            ring.pop_front();
        }
        ring.push_back(
            maint_core::logging::clean_log_message(&line, redact_user_paths).into_owned(),
        );
    }
    ring.into_iter().collect()
}

fn normalize_error_signature(line: &str) -> Option<String> {
    let trimmed = line.trim();
    let is_alert = trimmed.contains("[ERROR]")
        || trimmed.contains("[WARN")
        || trimmed.contains("[CRITICAL]")
        || trimmed.contains(" [E] ")
        || trimmed.contains("[ERR]");
    if !is_alert {
        return None;
    }
    // Drop leading `[2026-12-09 ...]` or `2026-12-09 ... ` prefix.
    let body = if let Some(rest) = trimmed.strip_prefix('[') {
        rest.split_once(']').map_or(trimmed, |(_, r)| r.trim())
    } else if trimmed.len() > 21 && trimmed.as_bytes().get(4) == Some(&b'-') {
        trimmed.split_once(' ').map_or(trimmed, |(_, r)| r.trim())
    } else {
        trimmed
    };
    let mut out = String::with_capacity(body.len().min(120));
    let mut digit_run = 0usize;
    let mut run_buf = String::new();
    for ch in body.chars() {
        if out.len() >= 115 {
            out.push_str("...");
            break;
        }
        if ch.is_ascii_digit() {
            digit_run += 1;
            run_buf.push(ch);
        } else {
            if digit_run >= 4 {
                out.push_str("<ID>");
            } else if digit_run > 0 {
                out.push_str(&run_buf);
            }
            digit_run = 0;
            run_buf.clear();
            out.push(ch);
        }
    }
    if digit_run >= 4 {
        out.push_str("<ID>");
    } else if !run_buf.is_empty() && out.len() < 118 {
        out.push_str(&run_buf);
    }
    Some(out)
}

fn collect_error_clusters(
    paths: &[PathBuf],
    redact_user_paths: bool,
) -> Vec<CompanionLogClusterRow> {
    let mut counts: HashMap<String, (usize, String)> = HashMap::new();
    for path in paths {
        for raw in read_redacted_tail(path, 500, redact_user_paths) {
            if let Some(sig) = normalize_error_signature(&raw) {
                let entry = counts.entry(sig).or_insert((0, raw.clone()));
                entry.0 += 1;
                entry.1 = raw;
            }
        }
    }
    let mut rows: Vec<CompanionLogClusterRow> = counts
        .into_iter()
        .map(
            |(signature, (count, latest_sample))| CompanionLogClusterRow {
                signature,
                count,
                latest_sample,
            },
        )
        .collect();
    rows.sort_by(|a, b| {
        b.count
            .cmp(&a.count)
            .then_with(|| a.signature.cmp(&b.signature))
    });
    rows.truncate(20);
    rows
}

fn is_safe_prunable_app_log(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    let low = path.to_string_lossy().to_ascii_lowercase();
    if low.starts_with(r"c:\windows")
        || low.starts_with(r"c:\program files")
        || low.contains(r"\appdata\local\maint\logs\")
    {
        return false;
    }
    let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    let nlow = name.to_ascii_lowercase();
    nlow.ends_with(".log") || nlow.contains(".log.")
}

fn prune_app_logs_for_specs(
    main_dir: &Path,
    out_dir: &Path,
    specs: &[&CompanionSupervisorSpec],
    dry_run: bool,
) -> AppLogPruneReport {
    let mut rep = AppLogPruneReport::default();
    let now = SystemTime::now();
    let global_ret = maint_core::config_plane::global_config_plane_pool()
        .snapshot_for(main_dir)
        .map(|s| s.observability.app_log_retention.clone())
        .unwrap_or_default();
    for spec in specs {
        let ret = match spec.app_log_retention {
            Some(ref r) => r.clone(),
            None => global_ret.clone(),
        };
        if !ret.enabled {
            continue;
        }
        let keep = ret.resolved_keep_latest_files();
        let max_age = Duration::from_secs(u64::from(ret.resolved_max_age_days()) * 86_400);
        let mut files: Vec<(SystemTime, u64, PathBuf)> = Vec::new();
        for g in &spec.app_log_globs {
            for fp in expand_safe_app_log_glob(g) {
                if !is_safe_prunable_app_log(&fp) {
                    continue;
                }
                if let Ok(meta) = fp.metadata() {
                    let mtime = meta.modified().unwrap_or(now);
                    files.push((mtime, meta.len(), fp));
                }
            }
        }
        files.sort_by_key(|a| std::cmp::Reverse(a.0));
        rep.scanned += files.len();
        let mut spec_pruned = 0usize;
        for (_, size_b, fp) in files.into_iter().skip(keep) {
            let age = fp
                .metadata()
                .ok()
                .and_then(|m| m.modified().ok())
                .and_then(|mt| now.duration_since(mt).ok())
                .unwrap_or_default();
            if age < max_age {
                continue;
            }
            if dry_run {
                rep.pruned += 1;
                rep.reclaimed_bytes = rep.reclaimed_bytes.saturating_add(size_b);
                rep.files.push(format!("DRYRUN:{}", fp.display()));
                spec_pruned += 1;
            } else if std::fs::remove_file(&fp).is_ok() {
                rep.pruned += 1;
                rep.reclaimed_bytes = rep.reclaimed_bytes.saturating_add(size_b);
                rep.files.push(fp.display().to_string());
                spec_pruned += 1;
            }
        }
        if !dry_run && spec_pruned > 0 {
            write_third_party_component_log_file_only(
                main_dir,
                out_dir,
                &spec.resolved_log_file_stem(),
                &spec.resolved_log_component(),
                "INFO",
                &format!(
                    "companion={} pruned_stale_app_logs={spec_pruned} keep={keep}",
                    spec.id
                ),
            );
        }
    }
    rep
}

/// Set Maint-managed TTL pause flag (`<out_dir>\state\companion-pause-<id>.json`).
pub fn pause_companion_spec(
    main_dir: &Path,
    out_dir: &Path,
    policy: &Policy,
    id: &str,
    ttl_sec: u64,
    reason: &str,
    dry_run: bool,
) -> anyhow::Result<CompanionReport> {
    let specs = effective_companions(out_dir, policy);
    let spec = specs
        .iter()
        .find(|s| s.id.eq_ignore_ascii_case(id.trim()))
        .ok_or_else(|| {
            maint_core::MaintError::InvalidConfig(format!("unknown companion id `{id}`"))
        })?;
    let flag_path = OutPaths::new(out_dir).companion_pause_file(&spec.id);
    if dry_run {
        let mut rep = CompanionReport::base(
            true,
            "pause",
            true,
            vec![CompanionSyncRow {
                id: spec.id.clone(),
                outcome: "would_pause".to_owned(),
                exit_code: None,
                error: None,
                probe: probe_companion_health_in(None, spec, Some(out_dir)),
            }],
        );
        rep.persisted = Some(false);
        rep.storage_path = Some(flag_path.display().to_string());
        return Ok(rep);
    }
    let (written_path, _st) = write_companion_pause_flag(out_dir, &spec.id, ttl_sec, reason)?;
    write_third_party_component_log_file_only(
        main_dir,
        out_dir,
        &spec.resolved_log_file_stem(),
        &spec.resolved_log_component(),
        "INFO",
        &format!(
            "companion={} paused ttl_sec={ttl_sec} reason={reason}",
            spec.id
        ),
    );
    let reload = signal_companion_reload(main_dir, policy);
    let probe = probe_companion_health_in(None, spec, Some(out_dir));
    let mut rep = CompanionReport::base(
        true,
        "pause",
        false,
        vec![CompanionSyncRow {
            id: spec.id.clone(),
            outcome: "paused".to_owned(),
            exit_code: None,
            error: None,
            probe,
        }],
    );
    rep.persisted = Some(true);
    rep.storage_path = Some(written_path.display().to_string());
    rep.hot_reload_signaled = Some(reload);
    Ok(rep)
}

/// Remove Maint-managed TTL pause flag (`<out_dir>\state\companion-pause-<id>.json`).
pub fn resume_companion_spec(
    main_dir: &Path,
    out_dir: &Path,
    policy: &Policy,
    id: &str,
    dry_run: bool,
) -> anyhow::Result<CompanionReport> {
    let specs = effective_companions(out_dir, policy);
    let spec = specs
        .iter()
        .find(|s| s.id.eq_ignore_ascii_case(id.trim()))
        .ok_or_else(|| {
            maint_core::MaintError::InvalidConfig(format!("unknown companion id `{id}`"))
        })?;
    let flag_path = OutPaths::new(out_dir).companion_pause_file(&spec.id);
    if dry_run {
        let mut rep = CompanionReport::base(
            true,
            "resume",
            true,
            vec![CompanionSyncRow {
                id: spec.id.clone(),
                outcome: "would_resume".to_owned(),
                exit_code: None,
                error: None,
                probe: probe_companion_health_in(None, spec, Some(out_dir)),
            }],
        );
        rep.persisted = Some(false);
        rep.storage_path = Some(flag_path.display().to_string());
        return Ok(rep);
    }
    let cleared = clear_companion_pause_flag(out_dir, &spec.id)?;
    if cleared {
        write_third_party_component_log_file_only(
            main_dir,
            out_dir,
            &spec.resolved_log_file_stem(),
            &spec.resolved_log_component(),
            "INFO",
            &format!("companion={} resumed (pause flag cleared)", spec.id),
        );
    }
    let reload = signal_companion_reload(main_dir, policy);
    let probe = probe_companion_health_in(None, spec, Some(out_dir));
    let mut rep = CompanionReport::base(
        true,
        "resume",
        false,
        vec![CompanionSyncRow {
            id: spec.id.clone(),
            outcome: if cleared {
                "resumed".to_owned()
            } else {
                "not_paused".to_owned()
            },
            exit_code: None,
            error: None,
            probe,
        }],
    );
    rep.persisted = Some(cleared);
    rep.storage_path = Some(flag_path.display().to_string());
    rep.hot_reload_signaled = Some(reload);
    Ok(rep)
}

/// Register or update a companion supervisor into `third-party-extensions.json` (`user_scope`)
/// or `policy.local.json`. Shared by CLI `maint companion register` and MCP `maint_extensions`.
pub fn upsert_companion_spec(
    main_dir: &Path,
    out_dir: &Path,
    policy: &Policy,
    spec: CompanionSupervisorSpec,
    user_scope: bool,
    dry_run: bool,
) -> anyhow::Result<CompanionReport> {
    spec.validate()?;
    if user_scope {
        validate_third_party_safe_companion(&spec)?;
    }
    let mut doc = load_third_party_extensions(out_dir);
    let mut next_admin = policy.companion_supervisors.clone();
    if user_scope {
        doc.third_party_companions
            .retain(|c| !c.id.trim().eq_ignore_ascii_case(spec.id.trim()));
        doc.third_party_companions.push(spec.clone());
    } else {
        next_admin.retain(|c| !c.id.trim().eq_ignore_ascii_case(spec.id.trim()));
        next_admin.push(spec.clone());
    }

    let storage_path = if user_scope {
        OutPaths::new(out_dir)
            .third_party_extensions()
            .display()
            .to_string()
    } else {
        maint_core::HomePaths::new(main_dir)
            .policy_local()
            .display()
            .to_string()
    };

    let probe = probe_companion_health_in(None, &spec, Some(out_dir));
    if dry_run {
        let mut rep = CompanionReport::base(
            true,
            "register",
            true,
            vec![CompanionSyncRow {
                id: spec.id,
                outcome: "would_register".to_owned(),
                exit_code: None,
                error: None,
                probe,
            }],
        );
        rep.persisted = Some(false);
        rep.storage_path = Some(storage_path);
        rep.hot_reload_signaled = Some(json!({ "user": false, "sys": false }));
        return Ok(rep);
    }

    let final_path = if user_scope {
        save_third_party_extensions(out_dir, &doc)?;
        storage_path
    } else {
        let val = serde_json::to_value(&next_admin)?;
        maint_core::pool::update_policy_local_overlay(main_dir, &[("companion_supervisors", val)])?
            .display()
            .to_string()
    };
    let reload = signal_companion_reload(main_dir, policy);
    let mut rep = CompanionReport::base(
        true,
        "register",
        false,
        vec![CompanionSyncRow {
            id: spec.id,
            outcome: "registered".to_owned(),
            exit_code: None,
            error: None,
            probe,
        }],
    );
    rep.persisted = Some(true);
    rep.storage_path = Some(final_path);
    rep.hot_reload_signaled = Some(reload);
    Ok(rep)
}

/// Remove a companion supervisor by ID from `third-party-extensions.json` or `policy.local.json`.
pub fn remove_companion_spec(
    main_dir: &Path,
    out_dir: &Path,
    policy: &Policy,
    id: &str,
    user_scope: bool,
    dry_run: bool,
) -> anyhow::Result<CompanionReport> {
    let target = id.trim();
    if target.is_empty() {
        return Err(maint_core::MaintError::InvalidConfig(
            "companion `id` must be non-empty".to_owned(),
        )
        .into());
    }
    let mut doc = load_third_party_extensions(out_dir);
    let in_ext = doc
        .third_party_companions
        .iter()
        .any(|c| c.id.trim().eq_ignore_ascii_case(target));
    let mut next_admin = policy.companion_supervisors.clone();
    let in_admin = next_admin
        .iter()
        .any(|c| c.id.trim().eq_ignore_ascii_case(target));
    let storage_path = if user_scope || in_ext {
        OutPaths::new(out_dir)
            .third_party_extensions()
            .display()
            .to_string()
    } else {
        maint_core::HomePaths::new(main_dir)
            .policy_local()
            .display()
            .to_string()
    };

    if dry_run {
        let mut rep = CompanionReport::base(true, "remove", true, Vec::new());
        rep.persisted = Some(false);
        rep.storage_path = Some(storage_path);
        rep.hot_reload_signaled = Some(json!({ "user": false, "sys": false }));
        return Ok(rep);
    }

    let mut persisted = false;
    let mut final_path = None;
    if in_ext {
        doc.third_party_companions
            .retain(|c| !c.id.trim().eq_ignore_ascii_case(target));
        save_third_party_extensions(out_dir, &doc)?;
        persisted = true;
        final_path = Some(
            OutPaths::new(out_dir)
                .third_party_extensions()
                .display()
                .to_string(),
        );
    }
    if !user_scope && in_admin {
        next_admin.retain(|c| !c.id.trim().eq_ignore_ascii_case(target));
        let val = serde_json::to_value(&next_admin)?;
        let lp = maint_core::pool::update_policy_local_overlay(
            main_dir,
            &[("companion_supervisors", val)],
        )?;
        persisted = true;
        final_path = Some(lp.display().to_string());
    }
    let reload = if persisted {
        Some(signal_companion_reload(main_dir, policy))
    } else {
        None
    };

    let mut rep = CompanionReport::base(true, "remove", false, Vec::new());
    rep.persisted = Some(persisted);
    rep.storage_path = final_path;
    rep.hot_reload_signaled = reload;
    Ok(rep)
}

/// Build consolidated dependency DAG topology + live daemon companion/task slot state payload.
pub fn build_topology_report_value(
    main_dir: &Path,
    out_dir: &Path,
    policy: &Policy,
) -> anyhow::Result<Value> {
    let mut merged_pol = policy.clone();
    let ext_doc = load_third_party_extensions(out_dir);
    let _ = merge_user_extensions_into_policy(&mut merged_pol, &ext_doc);
    let (stacks, _, merge_warnings) = load_merged_network_stacks(main_dir, out_dir);
    let dag = maint_core::third_party::build_extension_topology(&merged_pol, &stacks)?;
    let user_state_path = OutPaths::new(out_dir).daemon_user_state();
    let user_state: Value =
        maint_core::sync::read_json_no_bom(&user_state_path).unwrap_or(Value::Null);
    let live_companions = user_state
        .get("companions")
        .cloned()
        .unwrap_or_else(|| json!([]));
    let live_tasks = user_state
        .get("monitoredTasks")
        .cloned()
        .unwrap_or_else(|| json!([]));
    Ok(json!({
        "ok": true,
        "dag": dag,
        "nodeCount": dag.nodes.len(),
        "edgeCount": dag.edges.len(),
        "topoTiers": dag.topo_tiers,
        "mergeWarnings": merge_warnings,
        "liveCompanions": live_companions,
        "liveTasks": live_tasks,
    }))
}

/// Request a circuit-breaker reset for a configured companion or monitored custom task.
pub fn reset_companion_circuit(
    main_dir: &Path,
    out_dir: &Path,
    policy: &Policy,
    id: &str,
    dry_run: bool,
) -> anyhow::Result<CompanionReport> {
    let needle = id.trim();
    if needle.is_empty() {
        return Err(maint_core::MaintError::InvalidConfig(
            "circuit-reset requires non-empty --id".to_owned(),
        )
        .into());
    }
    let specs = effective_companions(out_dir, policy);
    let ext_doc = load_third_party_extensions(out_dir);
    let comp_match = specs
        .iter()
        .find(|s| s.id.trim().eq_ignore_ascii_case(needle));
    let task_match = policy
        .tasks_catalog
        .custom_specs
        .iter()
        .chain(ext_doc.third_party_tasks.iter())
        .find(|t| t.id.trim().eq_ignore_ascii_case(needle));
    let matched_id = if let Some(c) = comp_match {
        c.id.clone()
    } else if let Some(t) = task_match {
        t.id.clone()
    } else {
        return Err(maint_core::MaintError::InvalidConfig(format!(
            "unknown companion or monitored task id `{needle}`"
        ))
        .into());
    };

    let flag_path = OutPaths::new(out_dir).circuit_reset_file(&matched_id);
    if dry_run {
        let mut rep = CompanionReport::base(true, "circuit_reset", true, Vec::new());
        rep.persisted = Some(false);
        rep.storage_path = Some(flag_path.display().to_string());
        rep.circuit_reset = Some(json!({
            "id": matched_id,
            "wouldWriteFlag": true,
        }));
        return Ok(rep);
    }

    let written = maint_core::third_party::write_circuit_reset_flag(out_dir, &matched_id)?;
    let reload = signal_companion_reload(main_dir, policy);
    let mut rep = CompanionReport::base(true, "circuit_reset", false, Vec::new());
    rep.persisted = Some(true);
    rep.storage_path = Some(written.display().to_string());
    rep.hot_reload_signaled = Some(reload);
    rep.circuit_reset = Some(json!({
        "id": matched_id,
        "flagWritten": true,
    }));
    Ok(rep)
}

pub fn execute_companion_report(
    action: CompanionOp,
    main_dir: &Path,
    out_dir: &Path,
    policy: &Policy,
    dry_run: bool,
    approve: bool,
) -> anyhow::Result<CompanionReport> {
    let specs = effective_companions(out_dir, policy);
    match action {
        CompanionOp::Status { id, no_liveness } => {
            let selected = select_specs(&specs, id.as_deref());
            let probe_ctx = CompanionProbeContext::capture_for(&specs);
            let items = selected
                .into_iter()
                .map(|s| {
                    let probe = if no_liveness {
                        probe_companion_health_in(Some(&probe_ctx), s, Some(out_dir))
                    } else {
                        probe_companion_health_with_liveness_in(Some(&probe_ctx), s, Some(out_dir))
                    };
                    let outcome = if !s.enabled {
                        "disabled"
                    } else if probe.paused {
                        "paused"
                    } else if probe.dependency_up
                        && probe.all_companions_up
                        && !probe.semantic_healthy
                    {
                        "liveness_unhealthy"
                    } else if probe.dependency_up && probe.all_companions_up {
                        "running"
                    } else if probe.dependency_up {
                        "dependency_up_companion_down"
                    } else if probe.any_companion_up {
                        "dependency_down_companion_up"
                    } else {
                        "idle"
                    };
                    CompanionSyncRow {
                        id: s.id.clone(),
                        outcome: outcome.to_owned(),
                        exit_code: None,
                        error: None,
                        probe,
                    }
                })
                .collect();
            Ok(CompanionReport::base(true, "status", dry_run, items))
        }
        CompanionOp::Register {
            spec_json,
            spec_file,
            user_scope,
            optional,
            owner,
            log_component,
        } => {
            let raw = if let Some(inline) = spec_json {
                inline
            } else if let Some(fp) = spec_file {
                std::fs::read_to_string(&fp)?
            } else {
                return Err(maint_core::MaintError::InvalidConfig(
                    "companion register requires --spec-json or --spec-file".to_owned(),
                )
                .into());
            };
            let mut spec: CompanionSupervisorSpec = serde_json::from_str(&raw)?;
            if optional {
                spec.optional = true;
            }
            if let Some(o) = owner {
                spec.owner = o;
            }
            if let Some(lc) = log_component {
                spec.log_component = lc;
            }
            upsert_companion_spec(
                main_dir,
                out_dir,
                policy,
                spec,
                user_scope,
                dry_run || !approve,
            )
        }
        CompanionOp::Remove { id, user_scope } => remove_companion_spec(
            main_dir,
            out_dir,
            policy,
            &id,
            user_scope,
            dry_run || !approve,
        ),
        CompanionOp::Logs {
            id,
            lines,
            include_app_logs,
            cluster_errors,
            prune_app_logs,
        } => {
            let log_cfg = maint_core::config_plane::global_config_plane_pool()
                .snapshot_for(main_dir)
                .map(|s| (*s.observability).clone())
                .unwrap_or_default();
            let op_paths = OutPaths::new(out_dir);
            let selected = select_specs(&specs, id.as_deref());
            let prune_report = if prune_app_logs {
                Some(prune_app_logs_for_specs(
                    main_dir,
                    out_dir,
                    &selected,
                    dry_run || !approve,
                ))
            } else {
                None
            };
            let mut tails = Vec::new();
            let mut scan_paths: Vec<PathBuf> = Vec::new();
            for s in &selected {
                let comp_log = op_paths.companion_log_file(&s.resolved_log_file_stem());
                if comp_log.is_file() {
                    scan_paths.push(comp_log.clone());
                    tails.push(CompanionLogTailRow {
                        id: s.id.clone(),
                        path: comp_log.display().to_string(),
                        source: "companion_stream".to_owned(),
                        lines: read_redacted_tail(&comp_log, lines, log_cfg.redact_user_paths),
                    });
                }
                if include_app_logs || cluster_errors {
                    for g in &s.app_log_globs {
                        for fp in expand_safe_app_log_glob(g) {
                            scan_paths.push(fp.clone());
                            if include_app_logs {
                                tails.push(CompanionLogTailRow {
                                    id: s.id.clone(),
                                    path: fp.display().to_string(),
                                    source: "app_log_glob".to_owned(),
                                    lines: read_redacted_tail(
                                        &fp,
                                        lines,
                                        log_cfg.redact_user_paths,
                                    ),
                                });
                            }
                        }
                    }
                }
            }
            let error_clusters = if cluster_errors {
                collect_error_clusters(&scan_paths, log_cfg.redact_user_paths)
            } else {
                Vec::new()
            };
            let mut rep = CompanionReport::base(true, "logs", dry_run, Vec::new());
            rep.log_tails = tails;
            rep.error_clusters = error_clusters;
            rep.prune_report = prune_report;
            Ok(rep)
        }
        CompanionOp::Pause {
            id,
            ttl_sec,
            reason,
        } => pause_companion_spec(
            main_dir,
            out_dir,
            policy,
            &id,
            ttl_sec,
            reason.as_deref().unwrap_or("manual-pause"),
            dry_run || !approve,
        ),
        CompanionOp::Resume { id } => {
            resume_companion_spec(main_dir, out_dir, policy, &id, dry_run || !approve)
        }
        CompanionOp::Sync {
            id,
            wait_sec,
            stop_if_dep_down,
        } => {
            let (stacks, _, _) = load_merged_network_stacks(main_dir, out_dir);
            let net_cfg = maint_core::config_plane::global_config_plane_pool()
                .snapshot_for(main_dir)
                .map(|s| (*s.network).clone())
                .unwrap_or_default();
            let upstream_port = resolve_policy_upstream_port(&net_cfg);
            let selected = select_specs(&specs, id.as_deref());
            let probe_ctx = CompanionProbeContext::capture_for(&specs);
            let sync_opts = SyncOneOpts {
                ctx_probe: &probe_ctx,
                out_dir,
                wait_sec,
                stop_if_dep_down,
                dry_run,
                upstream_port,
                stacks: &stacks,
            };
            let items: Vec<CompanionSyncRow> = selected
                .into_iter()
                .map(|s| sync_one(s, &sync_opts))
                .collect();
            let ok = items.iter().all(|r| r.error.is_none());
            Ok(CompanionReport::base(ok, "sync", dry_run, items))
        }
        CompanionOp::Stop { id } => {
            let (stacks, _, _) = load_merged_network_stacks(main_dir, out_dir);
            let net_cfg = maint_core::config_plane::global_config_plane_pool()
                .snapshot_for(main_dir)
                .map(|s| (*s.network).clone())
                .unwrap_or_default();
            let upstream_port = resolve_policy_upstream_port(&net_cfg);
            let selected = select_specs(&specs, id.as_deref());
            let probe_ctx = CompanionProbeContext::capture_for(&specs);
            let items: Vec<CompanionSyncRow> = selected
                .into_iter()
                .map(|s| {
                    let probe = probe_companion_health_in(Some(&probe_ctx), s, Some(out_dir));
                    if s.stop_command.trim().is_empty() {
                        return CompanionSyncRow {
                            id: s.id.clone(),
                            outcome: "no_stop_command".to_owned(),
                            exit_code: None,
                            error: None,
                            probe,
                        };
                    }
                    if dry_run {
                        return CompanionSyncRow {
                            id: s.id.clone(),
                            outcome: "would_stop".to_owned(),
                            exit_code: None,
                            error: None,
                            probe,
                        };
                    }
                    let spawn_env = resolve_spawn_ctx_for_spec(s, upstream_port, &stacks, true);
                    match exec_companion_command_with_env(
                        &s.stop_command,
                        &s.stop_arguments,
                        &s.working_dir,
                        &spawn_env,
                    ) {
                        Ok(code) => CompanionSyncRow {
                            id: s.id.clone(),
                            outcome: if code == 0 {
                                "stopped".to_owned()
                            } else {
                                "stop_failed".to_owned()
                            },
                            exit_code: Some(code),
                            error: (code != 0)
                                .then(|| format!("stop command exited with code {code}")),
                            probe: probe_companion_health_in(None, s, Some(out_dir)),
                        },
                        Err(e) => CompanionSyncRow {
                            id: s.id.clone(),
                            outcome: "stop_error".to_owned(),
                            exit_code: None,
                            error: Some(e.to_string()),
                            probe,
                        },
                    }
                })
                .collect();
            let ok = items.iter().all(|r| r.error.is_none());
            Ok(CompanionReport::base(ok, "stop", dry_run, items))
        }
        CompanionOp::Topology => {
            let topo = build_topology_report_value(main_dir, out_dir, policy)?;
            let mut rep = CompanionReport::base(true, "topology", true, Vec::new());
            rep.topology = Some(topo);
            Ok(rep)
        }
        CompanionOp::CircuitReset { id } => {
            reset_companion_circuit(main_dir, out_dir, policy, &id, dry_run || !approve)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use maint_core::config::CompanionSupervisorSpec;

    #[test]
    fn user_scope_companion_register_logs_and_remove_roundtrip() {
        let dir_res = tempfile::tempdir();
        assert!(dir_res.is_ok());
        let Ok(dir) = dir_res else {
            return;
        };
        let main_dir = dir.path();
        let out_dir = main_dir.join("out");
        let pol = Policy::default();

        let spec = CompanionSupervisorSpec {
            id: "qqbot".to_owned(),
            enabled: true,
            optional: true,
            owner: "qq-agent-stack".to_owned(),
            dep_port: 18080,
            readiness_ports: vec![6185],
            start_command: r"C:\Python\pythonw.exe".to_owned(),
            start_arguments: "start.py".to_owned(),
            ..Default::default()
        };

        let up = upsert_companion_spec(main_dir, &out_dir, &pol, spec.clone(), true, false);
        assert!(up.is_ok(), "upsert failed: {:?}", up.err());
        assert_eq!(
            load_third_party_extensions(&out_dir)
                .third_party_companions
                .len(),
            1
        );

        let comp_log = OutPaths::new(&out_dir).companion_log_file(&spec.resolved_log_file_stem());
        if let Some(p) = comp_log.parent() {
            let _ = std::fs::create_dir_all(p);
        }
        let _ = std::fs::write(&comp_log, "line1\nline2\n");

        let logs_rep = execute_companion_report(
            CompanionOp::Logs {
                id: Some("qqbot".to_owned()),
                lines: 10,
                include_app_logs: false,
                cluster_errors: true,
                prune_app_logs: false,
            },
            main_dir,
            &out_dir,
            &pol,
            true,
            false,
        );
        assert!(logs_rep.is_ok());
        if let Ok(r) = logs_rep {
            assert_eq!(r.log_tails.len(), 1);
            assert_eq!(r.log_tails[0].lines, vec!["line1", "line2"]);
        }

        let paused = pause_companion_spec(main_dir, &out_dir, &pol, "qqbot", 120, "upgrade", false);
        assert!(paused.is_ok());
        if let Ok(pr) = paused {
            assert!(pr.items[0].probe.paused);
        }
        let resumed = resume_companion_spec(main_dir, &out_dir, &pol, "qqbot", false);
        assert!(resumed.is_ok());
        if let Ok(rr) = resumed {
            assert!(!rr.items[0].probe.paused);
        }

        let rm = remove_companion_spec(main_dir, &out_dir, &pol, "qqbot", true, false);
        assert!(rm.is_ok());
        assert!(load_third_party_extensions(&out_dir)
            .third_party_companions
            .is_empty());
    }

    #[test]
    fn user_scope_companion_rejects_shell_wrappers() {
        let dir_res = tempfile::tempdir();
        assert!(dir_res.is_ok());
        let Ok(dir) = dir_res else {
            return;
        };
        let pol = Policy::default();
        let bad = CompanionSupervisorSpec {
            id: "bad_shell".to_owned(),
            dep_port: 18080,
            readiness_ports: vec![6185],
            start_command: "cmd.exe".to_owned(),
            start_arguments: "/c echo hi".to_owned(),
            ..Default::default()
        };
        assert!(bad.validate().is_ok());
        assert!(upsert_companion_spec(dir.path(), dir.path(), &pol, bad, true, true).is_err());
    }

    #[test]
    fn companion_topology_and_circuit_reset_roundtrip() {
        let Ok(dir) = tempfile::tempdir() else {
            return;
        };
        let main_dir = dir.path();
        let out_dir = main_dir.join("out");
        let pol = Policy::default();
        let spec = CompanionSupervisorSpec {
            id: "bot_worker".to_owned(),
            owner: "bot-stack".to_owned(),
            enabled: true,
            optional: true,
            dep_port: 18080,
            readiness_ports: vec![6190],
            start_command: r"C:\Python\pythonw.exe".to_owned(),
            start_arguments: "start.py".to_owned(),
            depends_on: vec![maint_core::DependencySpec {
                target: maint_core::DependencyKind::NetworkStackReady {
                    id: "bot_net".to_owned(),
                },
                required: true,
                ..Default::default()
            }],
            ..Default::default()
        };
        let up_res = upsert_companion_spec(main_dir, &out_dir, &pol, spec, true, false);
        assert!(up_res.is_ok(), "upsert failed: {:?}", up_res.err());
        assert!(crate::net_stacks::upsert_network_stack_spec(
            main_dir,
            &out_dir,
            &pol,
            &maint_core::config::NetworkConfig::default(),
            maint_core::NetworkStackSpec {
                id: "bot_net".to_owned(),
                owner: "bot-stack".to_owned(),
                enabled: true,
                optional: true,
                mode: maint_core::NetworkRouteMode::DirectFirst,
                process_names: vec!["pythonw.exe".to_owned()],
                ..Default::default()
            },
            true,
            false,
        )
        .is_ok());

        let topo = build_topology_report_value(main_dir, &out_dir, &pol);
        assert!(topo.is_ok(), "topology failed: {:?}", topo.err());
        if let Ok(v) = topo {
            assert_eq!(v.get("ok").and_then(Value::as_bool), Some(true));
            assert!(v.get("nodeCount").and_then(Value::as_u64).unwrap_or(0) >= 2);
        }

        let dry_reset = reset_companion_circuit(main_dir, &out_dir, &pol, "bot_worker", true);
        assert!(dry_reset.is_ok());
        assert!(!OutPaths::new(&out_dir)
            .circuit_reset_file("bot_worker")
            .is_file());

        let live_reset = reset_companion_circuit(main_dir, &out_dir, &pol, "bot_worker", false);
        assert!(live_reset.is_ok());
        assert!(OutPaths::new(&out_dir)
            .circuit_reset_file("bot_worker")
            .is_file());
        assert!(maint_core::third_party::consume_circuit_reset_flag(
            &out_dir,
            "bot_worker"
        ));
        assert!(!OutPaths::new(&out_dir)
            .circuit_reset_file("bot_worker")
            .is_file());
    }
}
