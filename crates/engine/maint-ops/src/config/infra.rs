use super::dto::{ConfigMutationEventData, DaemonReloadSignalReply};
use super::targets::ConfigTargetKind;
use maint_core::config::catalog::FILE_UAC_PLAN_JSON;
use maint_core::config_plane::global_config_plane_pool;
use maint_core::logging::{LogLevel, MaintEvent, TraceScope, new_op_id};
use maint_core::pool::global_logging_policy_cache;
use maint_core::sync::write_atomic_utf8;
use maint_core::{MaintError, OutPaths, Policy, Result, to_json_value};
use std::path::{Path, PathBuf};

pub fn invalidate_target_cache(main_dir: &Path, target: ConfigTargetKind, _base_path: &Path) {
    match target {
        ConfigTargetKind::LoggingPolicy => {
            global_logging_policy_cache().invalidate(main_dir);
        }
        ConfigTargetKind::CatalogOverrides => {
            maint_core::pool::global_agent_catalog_cache().invalidate(main_dir);
        }
        ConfigTargetKind::Policy
        | ConfigTargetKind::Network
        | ConfigTargetKind::ThirdPartyExtensions
        | ConfigTargetKind::GovernanceProfile
        | ConfigTargetKind::DocsContract
        | ConfigTargetKind::Integrations => {}
    }
    let _ = global_config_plane_pool().force_reload(main_dir);
}

pub fn write_config_backup_in_out_dir(out_dir: &Path, src_file: &Path) -> Option<PathBuf> {
    if !src_file.is_file() {
        return None;
    }
    let raw = std::fs::read_to_string(src_file).ok()?;
    let bdir = OutPaths::new(out_dir).config_backups_dir();
    std::fs::create_dir_all(&bdir).ok()?;
    let stem = src_file
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(maint_core::config::catalog::DEFAULT_CONFIG_FILENAME);
    let stamp = new_op_id("cfgbak");
    let dest = bdir.join(format!("{stem}.{stamp}.bak"));
    write_atomic_utf8(&dest, &raw).ok()?;
    if let Ok(rd) = std::fs::read_dir(&bdir) {
        let mut items: Vec<(std::time::SystemTime, PathBuf)> = rd
            .flatten()
            .filter_map(|e| {
                let p = e.path();
                p.is_file().then(|| {
                    let mt = e
                        .metadata()
                        .and_then(|m| m.modified())
                        .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
                    (mt, p)
                })
            })
            .collect();
        if items.len() > 24 {
            items.sort_by_key(|(mt, _)| *mt);
            for (_, old_p) in items.iter().take(items.len() - 24) {
                let _ = std::fs::remove_file(old_p);
            }
        }
    }
    Some(dest)
}

fn is_sandbox_temp_dir(path: &Path) -> bool {
    let tmp = std::env::temp_dir();
    let norm = |p: &Path| {
        let s = p.to_string_lossy().replace('/', "\\");
        s.strip_prefix(r"\\?\")
            .unwrap_or(&s)
            .trim_end_matches('\\')
            .to_ascii_lowercase()
    };
    let p_norm = norm(path);
    let t_norm = norm(&tmp);
    !t_norm.is_empty() && (p_norm == t_norm || p_norm.starts_with(&format!("{t_norm}\\")))
}

/// Force-reload in-memory config plane and signal both resident daemons (`{ "user": bool, "sys": bool }`).
/// Skips host-global IPC signaling when invoked from unit/integration sandboxes under the OS temp directory.
#[must_use]
pub fn signal_daemons_reload_json(main_dir: &Path, policy: &Policy) -> serde_json::Value {
    let _ = global_config_plane_pool().force_reload(main_dir);
    if is_sandbox_temp_dir(main_dir) {
        return to_json_value(DaemonReloadSignalReply {
            user: false,
            sys: false,
            sandbox_skipped: true,
        })
        .unwrap_or(serde_json::Value::Null);
    }
    #[cfg(windows)]
    let (user, sys) = maint_win32::daemon_rt::signal_daemons_reload(policy);
    #[cfg(not(windows))]
    let (user, sys) = {
        let _ = policy;
        (false, false)
    };
    to_json_value(DaemonReloadSignalReply {
        user,
        sys,
        sandbox_skipped: false,
    })
    .unwrap_or(serde_json::Value::Null)
}

pub fn record_config_mutation_event(
    main_dir: &Path,
    out_dir: &Path,
    target: ConfigTargetKind,
    domain: Option<maint_core::config_plane::ConfigDomainId>,
    pointer: &str,
    action: &str,
) {
    let op_id = new_op_id("cfg");
    let trace_id = new_op_id("trcfg");
    let _scope = TraceScope::enter(trace_id.clone(), Some(&op_id));
    let state_p = OutPaths::new(out_dir).reload_trace_json();
    let _ = write_atomic_utf8(
        &state_p,
        &format!(
            "{{\"traceId\":\"{trace_id}\",\"opId\":\"{op_id}\",\"target\":\"{}\",\"domain\":\"{}\",\"ts\":\"{}\"}}\n",
            target.id(),
            domain.map_or_else(
                || target.default_domain_id(),
                maint_core::config_plane::ConfigDomainId::id
            ),
            maint_core::now_iso_utc()
        ),
    );
    let snap_gens = global_config_plane_pool()
        .snapshot_for(main_dir)
        .map(|s| s.generations)
        .unwrap_or_default();
    let dom_str = domain.map_or_else(
        || target.default_domain_id(),
        maint_core::config_plane::ConfigDomainId::id,
    );
    let ptr_str = if pointer.is_empty() { "/" } else { pointer };
    let data = to_json_value(ConfigMutationEventData {
        target: target.id(),
        domain: dom_str,
        pointer: ptr_str,
        generations: snap_gens,
    })
    .unwrap_or(serde_json::Value::Null);
    let msg = format!(
        "{action} target={} domain={dom_str} ptr={ptr_str}",
        target.id()
    );
    #[cfg(windows)]
    let _ = maint_win32::os_env::write_maint_event(MaintEvent {
        out_dir: Some(out_dir),
        main_dir,
        component: "maint-config",
        event: action,
        message: &msg,
        level: LogLevel::Info,
        op_id: &op_id,
        data: Some(&data),
    });
    #[cfg(not(windows))]
    let _ = maint_core::logging::write_maint_event_with(
        MaintEvent {
            out_dir: Some(out_dir),
            main_dir,
            component: "maint-config",
            event: action,
            message: &msg,
            level: LogLevel::Info,
            op_id: &op_id,
            data: Some(&data),
        },
        maint_core::platform_ports().lock,
        maint_core::platform_ports().privilege.is_elevated(),
    );
}

pub fn commit_high_il_file_ops(
    main_dir: &Path,
    op_tag: &str,
    writes: &[(PathBuf, String)],
    removals: &[PathBuf],
    notify_hot_reload: bool,
) -> Result<bool> {
    commit_high_il_file_ops_with_out(main_dir, None, op_tag, writes, removals, notify_hot_reload)
}

pub fn commit_high_il_file_ops_with_out(
    main_dir: &Path,
    out_dir_override: Option<&Path>,
    op_tag: &str,
    writes: &[(PathBuf, String)],
    removals: &[PathBuf],
    notify_hot_reload: bool,
) -> Result<bool> {
    if writes.is_empty() && removals.is_empty() {
        return Ok(false);
    }
    let mut pending_writes: Vec<&(PathBuf, String)> = Vec::new();
    let mut pending_removals: Vec<&PathBuf> = Vec::new();
    let mut need_uac = false;
    let can_uac = !maint_core::privilege_port().is_elevated();

    for item in writes {
        match write_atomic_utf8(&item.0, &item.1) {
            Ok(()) => {}
            Err(MaintError::IoPath { ref source, .. })
                if source.kind() == std::io::ErrorKind::PermissionDenied && can_uac =>
            {
                need_uac = true;
                pending_writes.push(item);
            }
            Err(e) => return Err(e),
        }
    }
    for rm_p in removals {
        if !rm_p.exists() {
            continue;
        }
        match std::fs::remove_file(rm_p) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied && can_uac => {
                need_uac = true;
                pending_removals.push(rm_p);
            }
            Err(e) => {
                return Err(MaintError::IoPath {
                    path: rm_p.clone(),
                    source: e,
                });
            }
        }
    }
    if !need_uac {
        return Ok(false);
    }

    let op_id = new_op_id(op_tag);
    let stage_dir = std::env::temp_dir().join(format!("maint_{op_id}"));
    std::fs::create_dir_all(&stage_dir).map_err(|source| MaintError::IoPath {
        path: stage_dir.clone(),
        source,
    })?;
    let mut sync_pairs: Vec<crate::uac_worker::SyncPair> = Vec::with_capacity(pending_writes.len());
    for (idx, (dst, content)) in pending_writes.iter().enumerate() {
        let leaf = dst
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(maint_core::config::catalog::DEFAULT_CONFIG_FILENAME);
        let staged = stage_dir.join(format!("{idx}_{leaf}"));
        write_atomic_utf8(&staged, content)?;
        sync_pairs.push(crate::uac_worker::SyncPair {
            src: staged.display().to_string(),
            dst: dst.display().to_string(),
        });
    }
    let remove_files: Vec<String> = pending_removals
        .into_iter()
        .map(|p| p.display().to_string())
        .collect();
    let plan_path = stage_dir.join(FILE_UAC_PLAN_JSON);
    let plan = crate::uac_worker::UacPlan {
        schema: 2,
        op_id,
        main_dir: main_dir.display().to_string(),
        out_dir_override: out_dir_override.map(|p| p.display().to_string()),
        sync_pairs,
        remove_files,
        notify_hot_reload,
        ..Default::default()
    };
    write_atomic_utf8(&plan_path, &maint_core::to_pretty_json(&plan)?)?;
    let uac_timeout_sec = global_config_plane_pool()
        .snapshot_for(main_dir)
        .map_or_else(
            |_| {
                u32::try_from(maint_core::config::catalog::DEFAULT_UAC_BATCH_TIMEOUT_SEC)
                    .unwrap_or(60)
            },
            |s| s.policy.deploy_pipeline.resolved_uac_timeout_sec(),
        );
    let uac_res = crate::uac_worker::launch_uac_batch(&plan_path, uac_timeout_sec);
    let _ = std::fs::remove_dir_all(&stage_dir);
    let done = uac_res?;
    if !done.ok {
        return Err(MaintError::ExternalCommand {
            cmd: format!("uac-batch({op_tag})"),
            exit_code: 1,
            stderr: done.errors.join("; "),
        });
    }
    Ok(true)
}
