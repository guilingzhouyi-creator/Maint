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
    network_ssot_path: Option<String>,
    network_profile: Option<Value>,
    process_families: Option<Value>,
    ports_config: Option<Value>,
    dns_doh_config: Option<Value>,
    network_stack: Option<Value>,
    stack_id: Option<String>,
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
    let current_policy = maint_core::global_policy_pool()
        .snapshot_for(main_dir)
        .map(|s| (*s.policy).clone())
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
            let sdir = current_policy.resolved_proxy_setup_dir_in(main_dir);
            let ports_p = sdir.join("ports.json");
            let doh_p = sdir.join(maint_core::config::catalog::REL_ARCHIVE_DNS_DOH_CONFIG);
            let ports = if ports_p.is_file() {
                maint_core::cached_ports_config(&ports_p)
                    .ok()
                    .map(|a| (*a).clone())
            } else {
                None
            };
            let doh = if doh_p.is_file() {
                maint_core::cached_doh_config(&doh_p)
                    .ok()
                    .map(|a| (*a).clone())
            } else {
                None
            };
            let normalized_port_map = maint_analytics::discovery::build_live_normalized_port_map(
                ports.as_ref(),
                None,
                None,
            )
            .summary();
            Ok(json!({
                "ok": true,
                "networkSsotPath": current_policy.network_ssot_path,
                "setupDir": sdir.display().to_string(),
                "networkProfile": current_policy.network_profile,
                "portsConfig": ports,
                "dnsDohConfig": doh,
                "normalizedPortMap": normalized_port_map,
                "networkDisclosure": cap.network_disclosure,
                "poolStats": maint_core::all_core_pool_stats(),
            }))
        }
        "apply_preset" | "set_config" => handle_mutate_net_config(
            action,
            &parsed,
            &current_policy,
            main_dir,
            out_dir,
            default_dry_run,
        ),
        "get_stacks" => {
            let rep =
                crate::ops_net_stacks::run_net_stacks_status(main_dir, out_dir, &current_policy)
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
    main_dir: &Path,
    out_dir: &Path,
    default_dry_run: bool,
) -> std::result::Result<Value, DispatchErr> {
    let dry_run = parsed.dry_run.unwrap_or(default_dry_run);
    let approve = parsed.approve.unwrap_or(false);
    let mutated = !dry_run && approve;

    let base_policy_p = main_dir.join(maint_core::config::catalog::REL_POLICY_JSON);
    let local_p = local_overlay_path(&base_policy_p)
        .unwrap_or_else(|| main_dir.join(maint_core::config::catalog::REL_POLICY_LOCAL_JSON));
    let mut simulated = current_policy.clone();
    let mut next_ports_opt: Option<PortsConfig> = None;
    let mut next_doh_opt: Option<DnsDohConfig> = None;

    if action == "apply_preset" {
        let preset = parsed
            .preset
            .as_deref()
            .unwrap_or("local_ports")
            .trim()
            .to_ascii_lowercase();
        match preset.as_str() {
            "neutral" => {
                simulated.network_profile = NetworkProfileCfg::default();
                simulated.network_profile.managed_by_user = Some(false);
            }
            "auto_proxy" | "auto" => {
                simulated.network_profile = NetworkProfileCfg::preset_auto_proxy();
                simulated.network_profile.managed_by_user = Some(true);
            }
            "local_ports" | "local" => {
                let cap = probe_capabilities(Some(main_dir), Some(out_dir));
                simulated.network_ssot_path =
                    maint_core::config::catalog::REL_PORTS_JSON.to_owned();
                simulated.network_profile = NetworkProfileCfg::preset_local_ports();
                next_ports_opt = Some(PortsConfig::build_neutral_managed_template(
                    &cap.network_disclosure.discovered_ports(),
                ));
            }
            "proxypair_doh" | "proxypair" => {
                simulated.network_profile = NetworkProfileCfg::preset_proxypair();
                if simulated.network_ssot_path.trim().is_empty() {
                    simulated.network_ssot_path =
                        maint_core::config::catalog::REL_PORTS_JSON.to_owned();
                }
                if !simulated
                    .resolved_proxy_setup_dir_in(main_dir)
                    .join("ports.json")
                    .is_file()
                {
                    next_ports_opt = Some(PortsConfig::preset_proxypair());
                }
            }
            other => {
                return Err(DispatchErr::Protocol(
                    -32602,
                    format!("unknown network preset `{other}`"),
                ));
            }
        }
        // The probe is selected separately from the networking preset.
        simulated.network_profile.https_probe = current_policy.network_profile.https_probe.clone();
    } else {
        if let Some(ssot) = parsed.network_ssot_path.as_deref() {
            simulated.network_ssot_path = ssot.trim().to_owned();
        }
        if let Some(np_val) = parsed.network_profile.as_ref() {
            let merged_np = if let Ok(mut cur_v) = serde_json::to_value(&simulated.network_profile)
            {
                if let (Some(dst), Some(src)) = (cur_v.as_object_mut(), np_val.as_object()) {
                    for (k, v) in src {
                        dst.insert(k.clone(), v.clone());
                    }
                }
                cur_v
            } else {
                np_val.clone()
            };
            simulated.network_profile =
                serde_json::from_value(merged_np).map_err(MaintError::from)?;
            simulated.network_profile.managed_by_user = Some(true);
        }
        if let Some(pf_val) = parsed.process_families.as_ref() {
            simulated.process_families =
                serde_json::from_value(pf_val.clone()).map_err(MaintError::from)?;
        }
        if let Some(pc_val) = parsed.ports_config.as_ref() {
            next_ports_opt =
                Some(serde_json::from_value(pc_val.clone()).map_err(MaintError::from)?);
        }
        if let Some(dc_val) = parsed.dns_doh_config.as_ref() {
            next_doh_opt = Some(serde_json::from_value(dc_val.clone()).map_err(MaintError::from)?);
        }
    }

    simulated.validate()?;
    let sdir = if simulated.network_ssot_path.trim().is_empty()
        && simulated.network_profile.proxy_root.trim().is_empty()
    {
        main_dir.join("config")
    } else {
        simulated.resolved_proxy_setup_dir_in(main_dir)
    };
    let ports_path = if simulated.network_ssot_path.trim().is_empty() {
        main_dir.join("config").join("ports.json")
    } else {
        let raw_ssot = PathBuf::from(expand_env_vars(simulated.network_ssot_path.trim()));
        if raw_ssot.is_absolute() {
            raw_ssot
        } else {
            main_dir.join(raw_ssot)
        }
    };
    let doh_path = sdir.join(maint_core::config::catalog::REL_ARCHIVE_DNS_DOH_CONFIG);

    if mutated {
        persist_network_mutation(
            action,
            parsed,
            &simulated,
            main_dir,
            &ports_path,
            &doh_path,
            next_ports_opt.as_ref(),
            next_doh_opt.as_ref(),
        )?;
    }

    let (proxy_cleanup_val, port_proxy_cleanup_val, tz_baseline_restored) =
        if mutated && !simulated.network_profile.enabled {
            cleanup_disabled_network_artifacts(&simulated, out_dir, &sdir)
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
        "policyLocalPath": local_p.display().to_string(),
        "portsJsonPath": ports_path.display().to_string(),
        "networkSsotPath": simulated.network_ssot_path,
        "networkProfile": simulated.network_profile,
        "portsConfigWritten": mutated && next_ports_opt.is_some(),
        "dohConfigWritten": mutated && next_doh_opt.is_some(),
        "proxyCleanup": proxy_cleanup_val,
        "portProxyCleanup": port_proxy_cleanup_val,
        "tzBaselineRestored": tz_baseline_restored,
        "hotReloadSignaled": hot_reload,
    }))
}

#[allow(clippy::too_many_arguments)]
fn persist_network_mutation(
    action: &str,
    parsed: &NetConfigArgs,
    simulated: &Policy,
    main_dir: &Path,
    ports_path: &Path,
    doh_path: &Path,
    next_ports_opt: Option<&PortsConfig>,
    next_doh_opt: Option<&DnsDohConfig>,
) -> std::result::Result<(), DispatchErr> {
    let mut patches = vec![(
        "network_ssot_path".to_owned(),
        json!(simulated.network_ssot_path),
    )];
    if let Value::Object(mut fields) =
        serde_json::to_value(&simulated.network_profile).map_err(MaintError::from)?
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
        patches.extend(
            fields
                .into_iter()
                .map(|(key, value)| (format!("/network_profile/{key}"), value)),
        );
    }
    if !simulated.process_families.is_empty() || parsed.process_families.is_some() {
        patches.push((
            "process_families".to_owned(),
            serde_json::to_value(&simulated.process_families).map_err(MaintError::from)?,
        ));
    }
    let patches: Vec<_> = patches
        .iter()
        .map(|(key, value)| (key.as_str(), value.clone()))
        .collect();
    let _ = maint_core::pool::update_policy_local_overlay(main_dir, &patches)?;

    if let Some(pc) = next_ports_opt {
        if let Some(p_parent) = ports_path.parent() {
            std::fs::create_dir_all(p_parent).map_err(|e| MaintError::IoPath {
                path: p_parent.to_path_buf(),
                source: e,
            })?;
        }
        let mut p_txt = serde_json::to_string_pretty(pc).map_err(MaintError::from)?;
        p_txt.push('\n');
        write_atomic_utf8(ports_path, &p_txt)?;
        maint_core::global_ports_cache().invalidate(ports_path);
    }
    if let Some(dc) = next_doh_opt {
        if let Some(d_parent) = doh_path.parent() {
            std::fs::create_dir_all(d_parent).map_err(|e| MaintError::IoPath {
                path: d_parent.to_path_buf(),
                source: e,
            })?;
        }
        let mut d_txt = serde_json::to_string_pretty(dc).map_err(MaintError::from)?;
        d_txt.push('\n');
        write_atomic_utf8(doh_path, &d_txt)?;
        maint_core::global_doh_cache().invalidate(doh_path);
    }
    Ok(())
}

fn cleanup_disabled_network_artifacts(
    simulated: &Policy,
    out_dir: &Path,
    sdir: &Path,
) -> (Value, Value, bool) {
    let mut proxy_cleanup_val = Value::Null;
    let mut port_proxy_cleanup_val = Value::Null;
    let tz_baseline_restored = maint_win32::restore_env_tz_from_baseline(
        &out_dir.join(maint_core::config::catalog::REL_ENV_TZ_BASELINE),
        Some(&out_dir.join(maint_core::config::catalog::REL_TZ_SYNC_REQUEST)),
        Some(simulated.network_profile.resolved_sys_tz_sync_event()),
    )
    .unwrap_or(false);
    let cascade_state_p = out_dir.join(maint_core::config::catalog::REL_CASCADE_PROXY_STATE);
    let marker_active =
        maint_win32::read_cascade_proxy_state(&cascade_state_p).is_some_and(|st| st.cascade_owned);
    let wsl_script = simulated.network_profile.resolved_wsl_proxy_script();
    let hygiene = maint_win32::probe_proxy_hygiene(false, wsl_script, marker_active, None);
    if marker_active || hygiene.orphan_cascade_detected {
        let cleaned = maint_win32::cleanup_cascade_proxy_artifacts(
            None,
            wsl_script,
            simulated.network_profile.http_client.resolved_no_proxy(),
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
    if let Some(wsl_port) = maint_win32::resolve_wsl_portproxy_listen_port(sdir) {
        let admin = maint_win32::os_env::is_current_process_admin();
        if admin {
            let (ok, changed) = maint_win32::remove_wsl_portproxy_with(
                wsl_port,
                &simulated.network_profile.supervisor_policy,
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
