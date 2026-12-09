use crate::cli_args::NetStacksCmd;
use crate::protocol::{effective_output_format, print_value, CliOutputFormat};
use anyhow::Result;
use maint_core::config::{expand_env_vars, OutPaths, Policy, PortsConfig};
use maint_core::network_stacks::{
    compile_network_stacks, load_admin_network_stacks, merge_network_stacks,
    resolve_companion_network_env, save_admin_network_stacks_local, validate_network_stack_spec,
    NetworkProcessAliasSpec, NetworkRuleProvenance, NetworkStackConflict, NetworkStackSpec,
    NetworkStacksDoc, ProxyBridgeProfileDoc, ResolvedCompanionNetwork,
};
use maint_core::sync::{read_json_no_bom, sha256_hex_file, write_atomic_utf8};
use maint_core::third_party::{load_third_party_extensions, save_third_party_extensions};
use maint_win32::{ensure_process_aliases, ProcessAliasSyncItem};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct NetStackSummaryRow {
    pub id: String,
    pub owner: String,
    pub scope: String,
    pub enabled: bool,
    pub optional: bool,
    pub priority: i32,
    pub mode: String,
    pub effective_process_names: Vec<String>,
    pub process_aliases: Vec<NetworkProcessAliasSpec>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct NetStacksReport {
    pub ok: bool,
    pub action: String,
    pub dry_run: bool,
    pub persisted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub storage_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_profile_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_profile_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lkg_profile_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub compiled_sha256: Option<String>,
    pub in_sync: bool,
    pub profile_updated: bool,
    pub stacks: Vec<NetStackSummaryRow>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub provenance: Vec<NetworkRuleProvenance>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub conflicts: Vec<NetworkStackConflict>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub merge_warnings: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub alias_sync: Vec<ProcessAliasSyncItem>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_env: Option<ResolvedCompanionNetwork>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hot_reload_signaled: Option<Value>,
}

fn expand_candidate_path(raw: &str, proxy_root: &Path, setup_dir: &Path) -> Option<PathBuf> {
    let t = raw.trim();
    if t.is_empty() {
        return None;
    }
    let rep = t
        .replace("%PROXY_SETUP%", &setup_dir.display().to_string())
        .replace("%PROXY_ROOT%", &proxy_root.display().to_string());
    let exp = expand_env_vars(&rep);
    (!exp.trim().is_empty()).then(|| PathBuf::from(exp.trim()))
}

pub(crate) fn load_merged_network_stacks(
    main_dir: &Path,
    out_dir: &Path,
) -> (NetworkStacksDoc, BTreeSet<String>, Vec<String>) {
    let admin = load_admin_network_stacks(main_dir);
    let admin_ids: BTreeSet<String> = admin
        .stacks
        .iter()
        .map(|s| s.id.trim().to_ascii_lowercase())
        .collect();
    let ext = load_third_party_extensions(out_dir);
    let (merged, warnings) = merge_network_stacks(&admin, &ext.network_stacks);
    (merged, admin_ids, warnings)
}

pub(crate) fn resolve_policy_upstream_port(main_dir: &Path, policy: &Policy) -> u16 {
    let sdir = policy.resolved_proxy_setup_dir_in(main_dir);
    let ports_p = if policy.network_ssot_path.trim().is_empty() {
        sdir.join(maint_core::config::catalog::FILE_PORTS_JSON)
    } else {
        let p = PathBuf::from(expand_env_vars(policy.network_ssot_path.trim()));
        if p.is_absolute() {
            p
        } else {
            main_dir.join(p)
        }
    };
    let ports_opt: Option<PortsConfig> = read_json_no_bom::<PortsConfig>(&ports_p).ok();
    ports_opt
        .as_ref()
        .map(|c| {
            c.resolve_proxy_ports(
                &policy.network_profile.upstream_role,
                &policy.network_profile.bridge_role,
            )
            .0
        })
        .unwrap_or(0)
}

pub(crate) fn resolve_active_and_base_profiles(
    main_dir: &Path,
    policy: &Policy,
    merged: &NetworkStacksDoc,
) -> (Option<PathBuf>, Option<PathBuf>) {
    let setup_dir = policy.resolved_proxy_setup_dir_in(main_dir);
    let proxy_root = if policy.network_profile.proxy_root.trim().is_empty() {
        setup_dir
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| setup_dir.clone())
    } else {
        PathBuf::from(expand_env_vars(policy.network_profile.proxy_root.trim()))
    };

    let active_opt = policy
        .network_profile
        .supervisor_policy
        .bridge_profile_candidates
        .iter()
        .filter_map(|raw| expand_candidate_path(raw, &proxy_root, &setup_dir))
        .find(|p| p.is_file())
        .or_else(|| {
            policy
                .network_profile
                .supervisor_policy
                .bridge_profile_candidates
                .first()
                .and_then(|raw| expand_candidate_path(raw, &proxy_root, &setup_dir))
        });

    let base_opt = if !merged.base_profile_path.trim().is_empty() {
        expand_candidate_path(&merged.base_profile_path, &proxy_root, &setup_dir)
    } else if let Some(ref active) = active_opt {
        let base_sidecar = PathBuf::from(format!("{}.base", active.display()));
        if base_sidecar.is_file() {
            Some(base_sidecar)
        } else if active.is_file() {
            Some(active.clone())
        } else {
            None
        }
    } else {
        None
    };

    (active_opt, base_opt)
}

fn lkg_sidecar_path(active: &Path) -> PathBuf {
    PathBuf::from(format!("{}.lkg", active.display()))
}

fn base_sidecar_path(active: &Path) -> PathBuf {
    PathBuf::from(format!("{}.base", active.display()))
}

fn build_stack_rows(
    doc: &NetworkStacksDoc,
    admin_ids: &BTreeSet<String>,
) -> Vec<NetStackSummaryRow> {
    let mut rows: Vec<NetStackSummaryRow> = doc
        .stacks
        .iter()
        .map(|s| {
            let scope = if admin_ids.contains(&s.id.trim().to_ascii_lowercase()) {
                "admin"
            } else {
                "user"
            };
            let mode = match s.mode {
                maint_core::NetworkRouteMode::DirectFirst => "direct_first",
                maint_core::NetworkRouteMode::ProxyFirst => "proxy_first",
                maint_core::NetworkRouteMode::DirectOnly => "direct_only",
                maint_core::NetworkRouteMode::Custom => "custom",
            };
            NetStackSummaryRow {
                id: s.id.clone(),
                owner: s.resolved_owner().to_owned(),
                scope: scope.to_owned(),
                enabled: s.enabled,
                optional: s.optional,
                priority: s.priority,
                mode: mode.to_owned(),
                effective_process_names: s.effective_rule_process_names(),
                process_aliases: s.process_aliases.clone(),
            }
        })
        .collect();
    rows.sort_by(|a, b| a.priority.cmp(&b.priority).then_with(|| a.id.cmp(&b.id)));
    rows
}

fn signal_daemons_reload(policy: &Policy) -> Value {
    let (user, sys) = maint_win32::daemon_rt::signal_daemons_reload(policy);
    json!({ "user": user, "sys": sys })
}

pub(crate) fn run_net_stacks_status(
    main_dir: &Path,
    out_dir: &Path,
    policy: &Policy,
) -> Result<NetStacksReport> {
    let (merged, admin_ids, merge_warnings) = load_merged_network_stacks(main_dir, out_dir);
    let upstream_port = resolve_policy_upstream_port(main_dir, policy);
    let (active_opt, base_opt) = resolve_active_and_base_profiles(main_dir, policy, &merged);
    let base_doc = base_opt
        .as_deref()
        .filter(|p| p.is_file())
        .and_then(|p| read_json_no_bom::<ProxyBridgeProfileDoc>(p).ok())
        .unwrap_or_default();
    let compiled = compile_network_stacks(
        &base_doc,
        &merged,
        (upstream_port > 0).then_some(upstream_port),
    )?;
    let active_sha = active_opt
        .as_deref()
        .filter(|p| p.is_file())
        .and_then(|p| sha256_hex_file(p).ok().map(|(h, _)| h));
    let in_sync = active_sha.as_deref() == Some(compiled.profile_sha256.as_str());
    let alias_sync = ensure_process_aliases(&compiled.process_aliases, true);

    Ok(NetStacksReport {
        ok: true,
        action: "status".to_owned(),
        dry_run: true,
        persisted: false,
        storage_path: None,
        active_profile_path: active_opt.map(|p| p.display().to_string()),
        base_profile_path: base_opt.map(|p| p.display().to_string()),
        lkg_profile_path: active_opt_ref_str(&merged, main_dir, policy),
        active_sha256: active_sha,
        compiled_sha256: Some(compiled.profile_sha256),
        in_sync,
        profile_updated: false,
        stacks: build_stack_rows(&merged, &admin_ids),
        provenance: compiled.provenance,
        conflicts: compiled.conflicts,
        merge_warnings,
        alias_sync,
        resolved_env: None,
        hot_reload_signaled: None,
    })
}

fn active_opt_ref_str(
    merged: &NetworkStacksDoc,
    main_dir: &Path,
    policy: &Policy,
) -> Option<String> {
    let (active_opt, _) = resolve_active_and_base_profiles(main_dir, policy, merged);
    active_opt.map(|p| lkg_sidecar_path(&p).display().to_string())
}

pub(crate) fn run_net_stacks_sync(
    main_dir: &Path,
    out_dir: &Path,
    policy: &Policy,
    dry_run: bool,
    approve: bool,
    rollback: bool,
) -> Result<NetStacksReport> {
    let effective_dry_run = dry_run || !approve;
    let (merged, admin_ids, merge_warnings) = load_merged_network_stacks(main_dir, out_dir);
    let upstream_port = resolve_policy_upstream_port(main_dir, policy);
    let (active_opt, base_opt) = resolve_active_and_base_profiles(main_dir, policy, &merged);

    let Some(active_p) = active_opt else {
        return Err(maint_core::MaintError::InvalidConfig(
            "no active ProxyBridge profile candidate resolved from network_profile.supervisor_policy.bridge_profile_candidates".to_owned(),
        )
        .into());
    };
    let lkg_p = lkg_sidecar_path(&active_p);

    if rollback {
        if !lkg_p.is_file() {
            return Err(maint_core::MaintError::InvalidConfig(format!(
                "missing rollback LKG profile snapshot: {}",
                lkg_p.display()
            ))
            .into());
        }
        let lkg_raw = maint_core::sync::read_utf8_no_bom(&lkg_p)?;
        let _: ProxyBridgeProfileDoc = serde_json::from_str(&lkg_raw)?;
        let target_sha = maint_core::sync::sha256_hex_bytes(lkg_raw.as_bytes());
        let active_sha = active_p
            .is_file()
            .then(|| sha256_hex_file(&active_p).ok().map(|(h, _)| h))
            .flatten();
        let changed = active_sha.as_deref() != Some(target_sha.as_str());
        let mut hot_reload = None;
        if !effective_dry_run && changed {
            write_atomic_utf8(&active_p, &lkg_raw)?;
            hot_reload = Some(signal_daemons_reload(policy));
        }
        return Ok(NetStacksReport {
            ok: true,
            action: "rollback".to_owned(),
            dry_run: effective_dry_run,
            persisted: !effective_dry_run && changed,
            storage_path: None,
            active_profile_path: Some(active_p.display().to_string()),
            base_profile_path: base_opt.map(|p| p.display().to_string()),
            lkg_profile_path: Some(lkg_p.display().to_string()),
            active_sha256: if !effective_dry_run && changed {
                Some(target_sha.clone())
            } else {
                active_sha
            },
            compiled_sha256: Some(target_sha),
            in_sync: !changed || (!effective_dry_run),
            profile_updated: !effective_dry_run && changed,
            stacks: build_stack_rows(&merged, &admin_ids),
            provenance: Vec::new(),
            conflicts: Vec::new(),
            merge_warnings,
            alias_sync: Vec::new(),
            resolved_env: None,
            hot_reload_signaled: hot_reload,
        });
    }

    let base_sidecar = base_sidecar_path(&active_p);
    let base_doc = base_opt
        .as_deref()
        .filter(|p| p.is_file())
        .and_then(|p| read_json_no_bom::<ProxyBridgeProfileDoc>(p).ok())
        .unwrap_or_default();

    let compiled = compile_network_stacks(
        &base_doc,
        &merged,
        (upstream_port > 0).then_some(upstream_port),
    )?;
    let alias_sync = ensure_process_aliases(&compiled.process_aliases, effective_dry_run);
    let alias_ok = alias_sync.iter().all(|a| a.error.is_none());

    let active_sha = active_p
        .is_file()
        .then(|| sha256_hex_file(&active_p).ok().map(|(h, _)| h))
        .flatten();
    let changed = active_sha.as_deref() != Some(compiled.profile_sha256.as_str());
    let mut hot_reload = None;

    if !effective_dry_run && changed {
        if merged.base_profile_path.trim().is_empty()
            && !base_sidecar.is_file()
            && active_p.is_file()
        {
            let orig_raw = maint_core::sync::read_utf8_no_bom(&active_p)?;
            write_atomic_utf8(&base_sidecar, &orig_raw)?;
        }
        if active_p.is_file() {
            let cur_raw = maint_core::sync::read_utf8_no_bom(&active_p)?;
            write_atomic_utf8(&lkg_p, &cur_raw)?;
        }
        write_atomic_utf8(&active_p, &compiled.rendered_json)?;
        hot_reload = Some(signal_daemons_reload(policy));
    }

    Ok(NetStacksReport {
        ok: alias_ok,
        action: "sync".to_owned(),
        dry_run: effective_dry_run,
        persisted: !effective_dry_run && changed,
        storage_path: None,
        active_profile_path: Some(active_p.display().to_string()),
        base_profile_path: Some(
            base_opt
                .unwrap_or_else(|| base_sidecar.clone())
                .display()
                .to_string(),
        ),
        lkg_profile_path: Some(lkg_p.display().to_string()),
        active_sha256: if !effective_dry_run && changed {
            Some(compiled.profile_sha256.clone())
        } else {
            active_sha
        },
        compiled_sha256: Some(compiled.profile_sha256),
        in_sync: !changed || !effective_dry_run,
        profile_updated: !effective_dry_run && changed,
        stacks: build_stack_rows(&merged, &admin_ids),
        provenance: compiled.provenance,
        conflicts: compiled.conflicts,
        merge_warnings,
        alias_sync,
        resolved_env: None,
        hot_reload_signaled: hot_reload,
    })
}

pub(crate) fn upsert_network_stack_spec(
    main_dir: &Path,
    out_dir: &Path,
    policy: &Policy,
    spec: NetworkStackSpec,
    user_scope: bool,
    dry_run: bool,
) -> Result<NetStacksReport> {
    validate_network_stack_spec(&spec, user_scope)?;
    let (storage_path, persisted) = if user_scope {
        let mut ext = load_third_party_extensions(out_dir);
        ext.network_stacks
            .retain(|s| !s.id.eq_ignore_ascii_case(&spec.id));
        ext.network_stacks.push(spec);
        let p = OutPaths::new(out_dir).third_party_extensions();
        if !dry_run {
            save_third_party_extensions(out_dir, &ext)?;
        }
        (p, !dry_run)
    } else {
        let hp = maint_core::HomePaths::new(main_dir);
        let mut doc = if hp.network_stacks_local().is_file() {
            read_json_no_bom::<NetworkStacksDoc>(&hp.network_stacks_local()).unwrap_or_default()
        } else {
            load_admin_network_stacks(main_dir)
        };
        doc.stacks.retain(|s| !s.id.eq_ignore_ascii_case(&spec.id));
        doc.stacks.push(spec);
        let p = hp.network_stacks_local();
        if !dry_run {
            save_admin_network_stacks_local(main_dir, &doc)?;
        }
        (p, !dry_run)
    };
    let hot_reload = (!dry_run).then(|| signal_daemons_reload(policy));
    let mut rep = run_net_stacks_status(main_dir, out_dir, policy)?;
    rep.action = "register".to_owned();
    rep.dry_run = dry_run;
    rep.persisted = persisted;
    rep.storage_path = Some(storage_path.display().to_string());
    rep.hot_reload_signaled = hot_reload;
    Ok(rep)
}

pub(crate) fn remove_network_stack_spec(
    main_dir: &Path,
    out_dir: &Path,
    policy: &Policy,
    id: &str,
    user_scope: bool,
    dry_run: bool,
) -> Result<NetStacksReport> {
    let target = id.trim();
    let (storage_path, existed, persisted) = if user_scope {
        let mut ext = load_third_party_extensions(out_dir);
        let before = ext.network_stacks.len();
        ext.network_stacks
            .retain(|s| !s.id.eq_ignore_ascii_case(target));
        let changed = ext.network_stacks.len() != before;
        let p = OutPaths::new(out_dir).third_party_extensions();
        if changed && !dry_run {
            save_third_party_extensions(out_dir, &ext)?;
        }
        (p, changed, changed && !dry_run)
    } else {
        let hp = maint_core::HomePaths::new(main_dir);
        let mut doc = load_admin_network_stacks(main_dir);
        let before = doc.stacks.len();
        doc.stacks.retain(|s| !s.id.eq_ignore_ascii_case(target));
        let changed = doc.stacks.len() != before;
        let p = hp.network_stacks_local();
        if changed && !dry_run {
            save_admin_network_stacks_local(main_dir, &doc)?;
        }
        (p, changed, changed && !dry_run)
    };
    let hot_reload = persisted.then(|| signal_daemons_reload(policy));
    let mut rep = run_net_stacks_status(main_dir, out_dir, policy)?;
    rep.ok = existed;
    rep.action = "remove".to_owned();
    rep.dry_run = dry_run;
    rep.persisted = persisted;
    rep.storage_path = Some(storage_path.display().to_string());
    rep.hot_reload_signaled = hot_reload;
    Ok(rep)
}

pub(crate) fn run_net_stacks_env(
    main_dir: &Path,
    out_dir: &Path,
    policy: &Policy,
    id: &str,
) -> Result<NetStacksReport> {
    let (merged, admin_ids, merge_warnings) = load_merged_network_stacks(main_dir, out_dir);
    let upstream_port = resolve_policy_upstream_port(main_dir, policy);
    let resolved = resolve_companion_network_env(id, upstream_port, &merged);
    Ok(NetStacksReport {
        ok: resolved.is_some(),
        action: "env".to_owned(),
        dry_run: true,
        persisted: false,
        storage_path: None,
        active_profile_path: None,
        base_profile_path: None,
        lkg_profile_path: None,
        active_sha256: None,
        compiled_sha256: None,
        in_sync: true,
        profile_updated: false,
        stacks: build_stack_rows(&merged, &admin_ids),
        provenance: Vec::new(),
        conflicts: Vec::new(),
        merge_warnings,
        alias_sync: Vec::new(),
        resolved_env: resolved,
        hot_reload_signaled: None,
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn cmd_net_stacks(
    action: NetStacksCmd,
    main_dir: &Path,
    out_dir: &Path,
    g_dry: bool,
    g_approve: bool,
    g_fmt: Option<CliOutputFormat>,
    g_agent: bool,
    g_quiet: bool,
) -> Result<i32> {
    let policy = maint_core::pool::global_policy_pool()
        .snapshot_for(main_dir)?
        .policy;
    let rep = match action {
        NetStacksCmd::Status => run_net_stacks_status(main_dir, out_dir, &policy)?,
        NetStacksCmd::Register {
            spec_json,
            spec_file,
            user_scope,
        } => {
            let raw = if let Some(inline) = spec_json {
                inline
            } else if let Some(fp) = spec_file {
                std::fs::read_to_string(&fp)?
            } else {
                return Err(maint_core::MaintError::InvalidConfig(
                    "net-stacks register requires --spec-json or --spec-file".to_owned(),
                )
                .into());
            };
            let spec: NetworkStackSpec = serde_json::from_str(&raw)?;
            upsert_network_stack_spec(
                main_dir,
                out_dir,
                &policy,
                spec,
                user_scope,
                g_dry || !g_approve,
            )?
        }
        NetStacksCmd::Remove { id, user_scope } => remove_network_stack_spec(
            main_dir,
            out_dir,
            &policy,
            &id,
            user_scope,
            g_dry || !g_approve,
        )?,
        NetStacksCmd::Sync { rollback } => {
            run_net_stacks_sync(main_dir, out_dir, &policy, g_dry, g_approve, rollback)?
        }
        NetStacksCmd::Env { id } => run_net_stacks_env(main_dir, out_dir, &policy, &id)?,
    };
    if !g_quiet {
        print_value(&rep, effective_output_format(g_fmt, g_agent))?;
    }
    Ok(if rep.ok { 0 } else { 10 })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli_args::Cli;
    use clap::Parser;
    use maint_core::network_stacks::{
        NetworkEnvPolicySpec, NetworkNoProxyMode, NetworkRouteMode, PbProxyConfig, PbProxyRule,
    };

    #[test]
    fn cli_parses_net_stacks_subcommands() {
        assert!(Cli::try_parse_from(["maint", "net-stacks", "status"]).is_ok());
        assert!(Cli::try_parse_from(["maint", "net-stacks", "sync", "--approve"]).is_ok());
        assert!(Cli::try_parse_from(["maint", "net-stacks", "env", "--id", "bot"]).is_ok());
    }

    #[test]
    fn user_scope_network_stack_register_compile_rollback_roundtrip() {
        let Ok(td) = tempfile::tempdir() else {
            return;
        };
        let main_dir = td.path().join("home");
        let out_dir = td.path().join("out");
        let setup_dir = td.path().join("setup");
        let _ = std::fs::create_dir_all(&setup_dir);
        let base_pb = setup_dir.join("base.pbprofile");
        let base_doc = ProxyBridgeProfileDoc {
            version: "1.0".to_owned(),
            localhost_via_proxy: false,
            is_traffic_logging_enabled: false,
            proxy_configs: vec![PbProxyConfig {
                id: 1,
                proxy_type: "socks5".to_owned(),
                host: "127.0.0.1".to_owned(),
                port: "8329".to_owned(),
                ..Default::default()
            }],
            proxy_rules: vec![PbProxyRule {
                process_name: "core.exe; node.exe".to_owned(),
                target_ports: "80;443".to_owned(),
                protocol: "TCP".to_owned(),
                action: "PROXY".to_owned(),
                is_enabled: true,
                proxy_config_id: 1,
                ..Default::default()
            }],
            ..Default::default()
        };
        let Ok(base_str) = serde_json::to_string_pretty(&base_doc) else {
            return;
        };
        assert!(write_atomic_utf8(&base_pb, &base_str).is_ok());

        let mut pol = Policy::default();
        pol.network_profile.enabled = true;
        pol.network_profile
            .supervisor_policy
            .bridge_profile_candidates = vec![base_pb.display().to_string()];

        let spec = NetworkStackSpec {
            id: "demo-direct".to_owned(),
            owner: "demo-app".to_owned(),
            enabled: true,
            optional: true,
            priority: 10,
            mode: NetworkRouteMode::DirectFirst,
            process_names: vec!["pythonw.exe".to_owned()],
            direct_domains: vec!["*.qq.com".to_owned(), "*.deepseek.com".to_owned()],
            env_policy: NetworkEnvPolicySpec {
                clear_system_proxy: true,
                no_proxy_mode: NetworkNoProxyMode::List,
                no_proxy_hosts: vec!["10.*".to_owned()],
                ..Default::default()
            },
            ..Default::default()
        };

        let reg = upsert_network_stack_spec(&main_dir, &out_dir, &pol, spec, true, false);
        assert!(reg.is_ok(), "register failed: {:?}", reg.err());
        let dry_sync = run_net_stacks_sync(&main_dir, &out_dir, &pol, true, false, false);
        assert!(dry_sync.is_ok());
        assert!(!dry_sync.as_ref().is_ok_and(|r| r.profile_updated));

        let live_sync = run_net_stacks_sync(&main_dir, &out_dir, &pol, false, true, false);
        assert!(live_sync.is_ok(), "sync failed: {:?}", live_sync.err());
        if let Ok(r) = live_sync {
            assert!(r.profile_updated);
            assert!(r.conflicts.is_empty());
        }
        let compiled_pb: ProxyBridgeProfileDoc = read_json_no_bom(&base_pb).unwrap_or_default();
        assert_eq!(compiled_pb.proxy_rules.len(), 2);
        assert_eq!(compiled_pb.proxy_rules[0].action, "DIRECT");
        assert_eq!(compiled_pb.proxy_rules[1].action, "PROXY");

        let rb = run_net_stacks_sync(&main_dir, &out_dir, &pol, false, true, true);
        assert!(rb.is_ok());
        let restored_pb: ProxyBridgeProfileDoc = read_json_no_bom(&base_pb).unwrap_or_default();
        assert_eq!(restored_pb.proxy_rules.len(), 1);
    }
}
