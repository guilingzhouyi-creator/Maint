use super::super::*;
use super::signal_hot_reload;

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct NetConfigArgs {
    action: Option<String>,
    deep: Option<bool>,
    setup_dir: Option<String>,
    dry_run: Option<bool>,
    approve: Option<bool>,
    preset: Option<String>,
    network_profile: Option<Value>,
    process_families: Option<Value>,
    ports_config: Option<Value>,
    dns_doh_config: Option<Value>,
    network_stack: Option<Value>,
    stack_id: Option<String>,
    generation: Option<u64>,
    user_scope: Option<bool>,
}

pub(crate) fn handle_maint_net_config(
    args: &Value,
    main_dir: &Path,
    out_dir: &Path,
    default_dry_run: bool,
) -> std::result::Result<Value, DispatchErr> {
    let parsed: NetConfigArgs = parse_typed_args(args)?;
    let action = parsed.action.as_deref().unwrap_or("get");
    let cfg_snap = maint_core::config_plane::global_config_plane_pool()
        .snapshot_for(main_dir)
        .ok();
    let current_policy = cfg_snap
        .as_ref()
        .map(|s| (*s.policy).clone())
        .unwrap_or_default();
    let current_network = cfg_snap
        .as_ref()
        .map(|s| (*s.network).clone())
        .unwrap_or_default();

    match action {
        "list_presets" => Ok(json!({
            "ok": true,
            "presets": [
                {
                    "id": "neutral",
                    "description": "Minimal neutral default with network management disabled (zero third-party proxy assumptions).",
                    "networkProfile": NetworkProfileCfg::default()
                },
                {
                    "id": "auto_proxy",
                    "description": "Vendor-agnostic automatic proxy/TUN discovery + stabilized GeoIP OS/WSL/toolchain timezone cascade with strict baseline restore on exit.",
                    "networkProfile": NetworkProfileCfg::preset_auto_proxy()
                },
                {
                    "id": "local_ports",
                    "description": "Normalized host local port inventory and LoopbackOnly verification template without third-party proxy vendor software.",
                    "networkProfile": NetworkProfileCfg::preset_local_ports()
                },
                {
                    "id": "proxypair_doh",
                    "description": "Full ProxyBridge + Mihomo/ClashVerge + DoH Guard + browser policy hardening preset.",
                    "networkProfile": NetworkProfileCfg::preset_proxypair()
                }
            ]
        })),
        "tz_probe" => exec_tz_probe(
            TzProbeArgs {
                setup_dir: parsed.setup_dir,
                deep: parsed.deep.unwrap_or(false),
            },
            main_dir,
            out_dir,
        ),
        "get" => {
            let cap = probe_capabilities(Some(main_dir), Some(out_dir));
            let sdir = current_network.resolved_proxy_setup_dir_in(main_dir);
            let net_path = maint_core::HomePaths::new(main_dir).network();
            let normalized_port_map = maint_analytics::discovery::build_live_normalized_port_map(
                current_network
                    .is_ports_configured()
                    .then_some(&current_network.ports),
                None,
                None,
            )
            .summary();
            Ok(json!({
                "ok": true,
                "networkConfigPath": net_path.display().to_string(),
                "setupDir": sdir.display().to_string(),
                "networkProfile": current_network.profile,
                "portsConfig": current_network.ports,
                "dnsDohConfig": current_network.doh,
                "networkStacks": current_network.stacks,
                "normalizedPortMap": normalized_port_map,
                "networkDisclosure": cap.network_disclosure,
                "poolStats": maint_core::all_core_pool_stats(),
            }))
        }
        "apply_preset" | "set_config" => handle_mutate_net_config(
            action,
            &parsed,
            &current_policy,
            &current_network,
            main_dir,
            out_dir,
            default_dry_run,
        ),
        "get_stacks" => {
            let rep =
                crate::ops_net_stacks::run_net_stacks_status(main_dir, out_dir, &current_network)
                    .map_err(|e| DispatchErr::Protocol(-32000, e.to_string()))?;
            serde_json::to_value(rep).map_err(|e| DispatchErr::Protocol(-32000, e.to_string()))
        }
        "compile_diagnostics" => {
            let rep =
                crate::ops_net_stacks::run_net_stacks_status(main_dir, out_dir, &current_network)
                    .map_err(|e| DispatchErr::Protocol(-32000, e.to_string()))?;
            let (merged, _, _) =
                crate::ops_net_stacks::load_merged_network_stacks(main_dir, out_dir);
            let upstream = crate::ops_net_stacks::resolve_policy_upstream_port(&current_network);
            let envs =
                maint_core::network_stacks::resolve_all_companion_network_envs(upstream, &merged);
            Ok(json!({
                "ok": rep.ok,
                "action": "compile_diagnostics",
                "inSync": rep.in_sync,
                "activeSha256": rep.active_sha256,
                "compiledSha256": rep.compiled_sha256,
                "conflicts": rep.conflicts,
                "provenance": rep.provenance,
                "mergeWarnings": rep.merge_warnings,
                "resolvedEnvs": envs,
            }))
        }
        "lkg_history" => {
            let ring_dir = maint_core::OutPaths::new(out_dir).network_lkg_ring_dir();
            let entries = maint_core::network_stacks::LkgCompileRing::list_entries(&ring_dir);
            Ok(json!({
                "ok": true,
                "action": "lkg_history",
                "ringDir": ring_dir.display().to_string(),
                "count": entries.len(),
                "entries": entries,
            }))
        }
        "diff_stacks" => {
            let rep =
                crate::ops_net_stacks::run_net_stacks_diff(main_dir, out_dir, &current_network)
                    .map_err(|e| DispatchErr::Protocol(-32000, e.to_string()))?;
            serde_json::to_value(rep).map_err(|e| DispatchErr::Protocol(-32000, e.to_string()))
        }
        "rollback_lkg_gen" => {
            let dry_run = parsed.dry_run.unwrap_or(default_dry_run);
            let approve = parsed.approve.unwrap_or(false);
            let rep = crate::ops_net_stacks::run_net_stacks_rollback_gen(
                main_dir,
                out_dir,
                &current_policy,
                &current_network,
                parsed.generation,
                dry_run,
                approve,
            )
            .map_err(|e| DispatchErr::Protocol(-32000, e.to_string()))?;
            serde_json::to_value(rep).map_err(|e| DispatchErr::Protocol(-32000, e.to_string()))
        }
        "sync_stacks" | "rollback_stacks" => {
            let dry_run = parsed.dry_run.unwrap_or(default_dry_run);
            let approve = parsed.approve.unwrap_or(false);
            let rollback = action == "rollback_stacks";
            let rep = crate::ops_net_stacks::run_net_stacks_sync(
                main_dir,
                out_dir,
                &current_policy,
                &current_network,
                dry_run,
                approve,
                rollback,
            )
            .map_err(|e| DispatchErr::Protocol(-32000, e.to_string()))?;
            serde_json::to_value(rep).map_err(|e| DispatchErr::Protocol(-32000, e.to_string()))
        }
        "register_stack" => {
            let dry_run = parsed.dry_run.unwrap_or(default_dry_run);
            let approve = parsed.approve.unwrap_or(false);
            let Some(val) = parsed.network_stack else {
                return Err(DispatchErr::Protocol(
                    -32602,
                    "`networkStack` object is required for register_stack".to_owned(),
                ));
            };
            let spec: maint_core::NetworkStackSpec =
                serde_json::from_value(val).map_err(MaintError::from)?;
            let rep = crate::ops_net_stacks::upsert_network_stack_spec(
                main_dir,
                out_dir,
                &current_policy,
                &current_network,
                spec,
                parsed.user_scope.unwrap_or(false),
                dry_run || !approve,
            )
            .map_err(|e| DispatchErr::Protocol(-32000, e.to_string()))?;
            serde_json::to_value(rep).map_err(|e| DispatchErr::Protocol(-32000, e.to_string()))
        }
        "remove_stack" => {
            let dry_run = parsed.dry_run.unwrap_or(default_dry_run);
            let approve = parsed.approve.unwrap_or(false);
            let sid = parsed.stack_id.as_deref().unwrap_or("").trim();
            if sid.is_empty() {
                return Err(DispatchErr::Protocol(
                    -32602,
                    "`stackId` is required for remove_stack".to_owned(),
                ));
            }
            let rep = crate::ops_net_stacks::remove_network_stack_spec(
                main_dir,
                out_dir,
                &current_policy,
                &current_network,
                sid,
                parsed.user_scope.unwrap_or(false),
                dry_run || !approve,
            )
            .map_err(|e| DispatchErr::Protocol(-32000, e.to_string()))?;
            serde_json::to_value(rep).map_err(|e| DispatchErr::Protocol(-32000, e.to_string()))
        }
        _ => Err(DispatchErr::Protocol(
            -32602,
            format!("unknown maint_net_config action `{action}`"),
        )),
    }
}

fn handle_mutate_net_config(
    action: &str,
    parsed: &NetConfigArgs,
    current_policy: &Policy,
    current_network: &maint_core::config::NetworkConfig,
    main_dir: &Path,
    out_dir: &Path,
    default_dry_run: bool,
) -> std::result::Result<Value, DispatchErr> {
    let dry_run = parsed.dry_run.unwrap_or(default_dry_run);
    let approve = parsed.approve.unwrap_or(false);
    let mutated = !dry_run && approve;

    let hp = maint_core::HomePaths::new(main_dir);
    let net_base_p = hp.network();
    let net_local_p = hp.network_local();
    let mut simulated_pol = current_policy.clone();
    let mut simulated_net = current_network.clone();
    let mut ports_changed = false;
    let mut doh_changed = false;

    if action == "apply_preset" {
        let preset = parsed
            .preset
            .as_deref()
            .unwrap_or("local_ports")
            .trim()
            .to_ascii_lowercase();
        match preset.as_str() {
            "neutral" => {
                simulated_net.profile = NetworkProfileCfg::default();
                simulated_net.profile.managed_by_user = Some(false);
            }
            "auto_proxy" | "auto" => {
                simulated_net.profile = NetworkProfileCfg::preset_auto_proxy();
                simulated_net.profile.managed_by_user = Some(true);
            }
            "local_ports" | "local" => {
                let cap = probe_capabilities(Some(main_dir), Some(out_dir));
                simulated_net.profile = NetworkProfileCfg::preset_local_ports();
                simulated_net.ports = PortsConfig::build_neutral_managed_template(
                    &cap.network_disclosure.discovered_ports(),
                );
                ports_changed = true;
            }
            "proxypair_doh" | "proxypair" => {
                simulated_net.profile = NetworkProfileCfg::preset_proxypair();
                if !simulated_net.is_ports_configured() {
                    simulated_net.ports = PortsConfig::preset_proxypair();
                    ports_changed = true;
                }
            }
            other => {
                return Err(DispatchErr::Protocol(
                    -32602,
                    format!("unknown network preset `{other}`"),
                ));
            }
        }
        simulated_net.profile.https_probe = current_network.profile.https_probe.clone();
    } else {
        if let Some(np_val) = parsed.network_profile.as_ref() {
            let merged_np = if let Ok(mut cur_v) = serde_json::to_value(&simulated_net.profile) {
                if let (Some(dst), Some(src)) = (cur_v.as_object_mut(), np_val.as_object()) {
                    for (k, v) in src {
                        dst.insert(k.clone(), v.clone());
                    }
                }
                cur_v
            } else {
                np_val.clone()
            };
            simulated_net.profile = serde_json::from_value(merged_np).map_err(MaintError::from)?;
            simulated_net.profile.managed_by_user = Some(true);
        }
        if let Some(pf_val) = parsed.process_families.as_ref() {
            simulated_pol.process_families =
                serde_json::from_value(pf_val.clone()).map_err(MaintError::from)?;
        }
        if let Some(pc_val) = parsed.ports_config.as_ref() {
            simulated_net.ports =
                serde_json::from_value(pc_val.clone()).map_err(MaintError::from)?;
            ports_changed = true;
        }
        if let Some(dc_val) = parsed.dns_doh_config.as_ref() {
            simulated_net.doh = serde_json::from_value(dc_val.clone()).map_err(MaintError::from)?;
            doh_changed = true;
        }
    }

    simulated_net.validate()?;
    simulated_pol.validate()?;
    let sdir = simulated_net.resolved_proxy_setup_dir_in(main_dir);

    if mutated {
        persist_network_mutation(NetworkMutationSave {
            action,
            parsed,
            simulated_pol: &simulated_pol,
            simulated_net: &simulated_net,
            main_dir,
            net_base_p: &net_base_p,
            ports_changed,
            doh_changed,
        })?;
        let _ = maint_core::config_plane::global_config_plane_pool().force_reload(main_dir);
    }

    let (proxy_cleanup_val, port_proxy_cleanup_val, tz_baseline_restored) =
        if mutated && !simulated_net.profile.enabled {
            cleanup_disabled_network_artifacts(&simulated_net, out_dir, &sdir)
        } else {
            (Value::Null, Value::Null, false)
        };

    let hot_reload = if mutated {
        signal_hot_reload(main_dir)
    } else {
        json!({ "user": false, "sys": false })
    };
    Ok(json!({
        "ok": true,
        "action": action,
        "dryRun": !mutated,
        "persisted": mutated,
        "networkLocalPath": net_local_p.display().to_string(),
        "networkProfile": simulated_net.profile,
        "portsConfigWritten": mutated && ports_changed,
        "dohConfigWritten": mutated && doh_changed,
        "proxyCleanup": proxy_cleanup_val,
        "portProxyCleanup": port_proxy_cleanup_val,
        "tzBaselineRestored": tz_baseline_restored,
        "hotReloadSignaled": hot_reload,
    }))
}

struct NetworkMutationSave<'a> {
    action: &'a str,
    parsed: &'a NetConfigArgs,
    simulated_pol: &'a Policy,
    simulated_net: &'a maint_core::config::NetworkConfig,
    main_dir: &'a Path,
    net_base_p: &'a Path,
    ports_changed: bool,
    doh_changed: bool,
}

fn persist_network_mutation(save: NetworkMutationSave<'_>) -> std::result::Result<(), DispatchErr> {
    let NetworkMutationSave {
        action,
        parsed,
        simulated_pol,
        simulated_net,
        main_dir,
        net_base_p,
        ports_changed,
        doh_changed,
    } = save;
    let mut net_patches: Vec<(String, Value)> = Vec::new();
    if let Value::Object(mut fields) =
        serde_json::to_value(&simulated_net.profile).map_err(MaintError::from)?
    {
        if action == "apply_preset"
            || parsed
                .network_profile
                .as_ref()
                .and_then(|v| v.get("https_probe"))
                .is_none()
        {
            fields.remove("https_probe");
        }
        net_patches.extend(
            fields
                .into_iter()
                .map(|(key, value)| (format!("/profile/{key}"), value)),
        );
    }
    if ports_changed {
        net_patches.push((
            "/ports".to_owned(),
            serde_json::to_value(&simulated_net.ports).map_err(MaintError::from)?,
        ));
    }
    if doh_changed {
        net_patches.push((
            "/doh".to_owned(),
            serde_json::to_value(&simulated_net.doh).map_err(MaintError::from)?,
        ));
    }
    let refs: Vec<(&str, Value)> = net_patches
        .iter()
        .map(|(k, v)| (k.as_str(), v.clone()))
        .collect();
    if !refs.is_empty() {
        let _ = maint_core::pool::update_config_local_overlay(net_base_p, &refs, true)?;
    }
    if parsed.process_families.is_some() {
        let pf_val =
            serde_json::to_value(&simulated_pol.process_families).map_err(MaintError::from)?;
        let _ = maint_core::pool::update_policy_local_overlay(
            main_dir,
            &[("process_families", pf_val)],
        )?;
    }
    Ok(())
}

fn cleanup_disabled_network_artifacts(
    simulated: &maint_core::config::NetworkConfig,
    out_dir: &Path,
    sdir: &Path,
) -> (Value, Value, bool) {
    let mut proxy_cleanup_val = Value::Null;
    let mut port_proxy_cleanup_val = Value::Null;
    let tz_baseline_restored = maint_win32::restore_env_tz_from_baseline(
        &out_dir.join(maint_core::config::catalog::REL_ENV_TZ_BASELINE),
        Some(&out_dir.join(maint_core::config::catalog::REL_TZ_SYNC_REQUEST)),
        Some(simulated.profile.resolved_sys_tz_sync_event()),
    )
    .unwrap_or(false);
    let cascade_state_p = out_dir.join(maint_core::config::catalog::REL_CASCADE_PROXY_STATE);
    let marker_active =
        maint_win32::read_cascade_proxy_state(&cascade_state_p).is_some_and(|st| st.cascade_owned);
    let wsl_script = simulated.profile.resolved_wsl_proxy_script();
    let hygiene = maint_win32::probe_proxy_hygiene(false, wsl_script, marker_active, None);
    if marker_active || hygiene.orphan_cascade_detected {
        let cleaned = maint_win32::cleanup_cascade_proxy_artifacts(
            None,
            wsl_script,
            simulated.profile.http_client.resolved_no_proxy(),
            true,
            false,
        );
        let _ = maint_win32::write_cascade_proxy_state(
            &cascade_state_p,
            &maint_win32::CascadeProxyState {
                schema: 1,
                cascade_owned: false,
                upstream_port: 0,
                wsl_proxy_script: wsl_script.to_owned(),
                updated_utc: maint_core::now_iso_utc(),
            },
        );
        if let Ok(v) = serde_json::to_value(cleaned) {
            proxy_cleanup_val = v;
        }
    }
    if let Some(wsl_port) = simulated
        .ports
        .bridges
        .wsl_port_proxy
        .as_ref()
        .map(|w| w.port)
        .filter(|&p| p > 0)
        .or_else(|| maint_win32::resolve_wsl_portproxy_listen_port(sdir))
    {
        let admin = maint_win32::os_env::is_current_process_admin();
        if admin {
            let (ok, changed) = maint_win32::remove_wsl_portproxy_with(
                wsl_port,
                &simulated.profile.supervisor_policy,
            );
            port_proxy_cleanup_val = json!({
                "port": wsl_port,
                "elevated": true,
                "cleanOrRemoved": ok,
                "changed": changed,
            });
        } else {
            port_proxy_cleanup_val = json!({
                "port": wsl_port,
                "elevated": false,
                "delegatedToSysHotReload": true,
                "manualFallback": "maint doh restore --full (Admin)",
            });
        }
    }
    (
        proxy_cleanup_val,
        port_proxy_cleanup_val,
        tz_baseline_restored,
    )
}
