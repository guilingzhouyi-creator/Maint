use super::super::*;
use super::signal_hot_reload;
use crate::governance_gate::{OpsMutationGateReq, authorize_ops_mutation_with_policy_req};
use maint_core::AccessTier;
use maint_core::config::{NetworkProfileCfg, PortsConfig};
use maint_core::error::MaintError;
#[cfg(windows)]
use maint_observe::discovery::probe_capabilities;
use serde::Serialize;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct NetPresetEntry {
    id: &'static str,
    description: &'static str,
    network_profile: NetworkProfileCfg,
}

#[derive(Serialize)]
struct NetPresetsReply {
    ok: bool,
    presets: Vec<NetPresetEntry>,
}

#[cfg(not(windows))]
#[derive(Serialize)]
struct UnsupportedPortMap {
    supported: bool,
    platform: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct NetGetReply<'a, S, N, D, P> {
    ok: bool,
    network_config_path: String,
    setup_dir: String,
    network_profile: &'a NetworkProfileCfg,
    ports_config: &'a PortsConfig,
    dns_doh_config: &'a maint_core::config::DnsDohConfig,
    network_stacks: &'a S,
    normalized_port_map: N,
    network_disclosure: D,
    pool_stats: P,
}

#[derive(Serialize)]
struct ReloadFalsePair {
    user: bool,
    sys: bool,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct NetMutateReply<'a> {
    ok: bool,
    action: &'a str,
    dry_run: bool,
    persisted: bool,
    network_local_path: String,
    network_profile: &'a NetworkProfileCfg,
    ports_config_written: bool,
    doh_config_written: bool,
    proxy_cleanup: Value,
    port_proxy_cleanup: Value,
    tz_baseline_restored: bool,
    hot_reload_signaled: Value,
}

mod stacks;

#[derive(Default)]
pub(super) struct NetConfigArgs {
    pub dry_run: Option<bool>,
    pub approve: Option<bool>,
    pub preset: Option<String>,
    pub network_profile: Option<Value>,
    pub process_families: Option<Value>,
    pub ports_config: Option<Value>,
    pub dns_doh_config: Option<Value>,
    pub network_stack: Option<Value>,
    pub stack_id: Option<String>,
    pub generation: Option<u64>,
    pub user_scope: Option<bool>,
}

impl FromJsonArgs for NetConfigArgs {
    fn from_json_args(a: &JsonArgs<'_>) -> std::result::Result<Self, DispatchErr> {
        Ok(Self {
            dry_run: a.opt_bool("dryRun")?,
            approve: a.opt_bool("approve")?,
            preset: a.opt_str("preset")?,
            network_profile: a.opt_val("networkProfile"),
            process_families: a.opt_val("processFamilies"),
            ports_config: a.opt_val("portsConfig"),
            dns_doh_config: a.opt_val("dnsDohConfig"),
            network_stack: a.opt_val("networkStack"),
            stack_id: a.opt_str("stackId")?,
            generation: a
                .opt_u64("lastKnownGoodGeneration")?
                .or(a.opt_u64("generation")?),
            user_scope: a.opt_bool("userScope")?,
        })
    }
}

pub(crate) fn handle_net_control_action(
    action: &str,
    args: &Value,
    main_dir: &Path,
    out_dir: &Path,
    default_dry_run: bool,
) -> std::result::Result<Value, DispatchErr> {
    let parsed: NetConfigArgs = parse_typed_args(args)?;
    let cfg_snap = maint_core::config_plane::global_config_plane_pool()
        .snapshot_for(main_dir)
        .ok();
    let current_policy = cfg_snap
        .as_ref()
        .map(|s| std::sync::Arc::clone(&s.policy))
        .unwrap_or_else(|| std::sync::Arc::new(Policy::default()));
    let current_network = cfg_snap
        .as_ref()
        .map(|s| std::sync::Arc::clone(&s.network))
        .unwrap_or_else(|| std::sync::Arc::new(maint_core::config::NetworkConfig::default()));

    match action {
        "list_presets" => maint_core::to_json_value(NetPresetsReply {
            ok: true,
            presets: vec![
                NetPresetEntry {
                    id: "neutral",
                    description: "Minimal neutral default with network management disabled (zero third-party proxy assumptions).",
                    network_profile: NetworkProfileCfg::default(),
                },
                NetPresetEntry {
                    id: "auto_proxy",
                    description: "Vendor-agnostic automatic proxy/TUN discovery + stabilized GeoIP OS/WSL/toolchain timezone cascade with strict baseline restore on exit.",
                    network_profile: NetworkProfileCfg::preset_auto_proxy(),
                },
                NetPresetEntry {
                    id: "local_ports",
                    description: "Normalized host local port inventory and LoopbackOnly verification template without third-party proxy vendor software.",
                    network_profile: NetworkProfileCfg::preset_local_ports(),
                },
                NetPresetEntry {
                    id: "relay_doh",
                    description: "Dual-role local upstream + relay bridge + DoH Guard + browser policy hardening preset.",
                    network_profile: NetworkProfileCfg::preset_relay_doh(),
                },
            ],
        })
        .map_err(|e| DispatchErr::Protocol(-32603, e.to_string())),
        "get" => {
            #[cfg(windows)]
            let (cap, normalized_port_map) = (
                probe_capabilities(Some(main_dir), Some(out_dir)),
                maint_observe::discovery::build_live_normalized_port_map(
                    current_network
                        .is_ports_configured()
                        .then_some(&current_network.ports),
                    None,
                    None,
                )
                .summary(),
            );
            #[cfg(not(windows))]
            let (cap, normalized_port_map) = (
                maint_core::capabilities::build_capability_registry(
                    maint_core::capabilities::ProbeSnapshot {
                        maint_home: main_dir.to_path_buf(),
                        out_dir: out_dir.to_path_buf(),
                        ..Default::default()
                    },
                ),
                maint_core::to_json_value(UnsupportedPortMap {
                    supported: false,
                    platform: maint_core::platform_ports().identity.id,
                })
                .unwrap_or(Value::Null),
            );
            let sdir = current_network.resolved_proxy_setup_dir_in(main_dir);
            let net_path = maint_core::HomePaths::new(main_dir).network();
            maint_core::to_json_value(NetGetReply {
                ok: true,
                network_config_path: net_path.display().to_string(),
                setup_dir: sdir.display().to_string(),
                network_profile: &current_network.profile,
                ports_config: &current_network.ports,
                dns_doh_config: &current_network.doh,
                network_stacks: &current_network.stacks,
                normalized_port_map,
                network_disclosure: cap.network_disclosure,
                pool_stats: maint_core::all_core_pool_stats(),
            })
            .map_err(|e| DispatchErr::Protocol(-32603, e.to_string()))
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
        _ => stacks::handle_net_stacks_action(
            action,
            &parsed,
            &current_policy,
            &current_network,
            main_dir,
            out_dir,
            default_dry_run,
        ),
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
            "auto_proxy" => {
                simulated_net.profile = NetworkProfileCfg::preset_auto_proxy();
                simulated_net.profile.managed_by_user = Some(true);
            }
            "local_ports" => {
                #[cfg(windows)]
                let cap = probe_capabilities(Some(main_dir), Some(out_dir));
                #[cfg(not(windows))]
                let cap = maint_core::capabilities::build_capability_registry(
                    maint_core::capabilities::ProbeSnapshot {
                        maint_home: main_dir.to_path_buf(),
                        out_dir: out_dir.to_path_buf(),
                        ..Default::default()
                    },
                );
                simulated_net.profile = NetworkProfileCfg::preset_local_ports();
                simulated_net.ports = PortsConfig::build_neutral_managed_template(
                    &cap.network_disclosure.discovered_ports(),
                );
                ports_changed = true;
            }
            "relay_doh" => {
                simulated_net.profile = NetworkProfileCfg::preset_relay_doh();
                if !simulated_net.is_ports_configured() {
                    simulated_net.ports = PortsConfig::preset_relay_doh();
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
            let merged_np = if let Ok(mut cur_v) = maint_core::to_json_value(&simulated_net.profile)
            {
                maint_core::config::merge_json_overlay(&mut cur_v, np_val.clone());
                cur_v
            } else {
                np_val.clone()
            };
            simulated_net.profile = maint_core::json_val::from_json_value(merged_np)?;
            simulated_net.profile.managed_by_user = Some(true);
        }
        if let Some(pf_val) = parsed.process_families.as_ref() {
            simulated_pol.process_families = maint_core::json_val::from_json_value(pf_val.clone())?;
        }
        if let Some(pc_val) = parsed.ports_config.as_ref() {
            simulated_net.ports = maint_core::json_val::from_json_value(pc_val.clone())?;
            ports_changed = true;
        }
        if let Some(dc_val) = parsed.dns_doh_config.as_ref() {
            simulated_net.doh = maint_core::json_val::from_json_value(dc_val.clone())?;
            doh_changed = true;
        }
    }

    simulated_net.validate()?;
    simulated_pol.validate()?;

    if mutated {
        let _receipt = authorize_ops_mutation_with_policy_req(
            current_policy,
            Some(out_dir),
            OpsMutationGateReq {
                ctx: None,
                action_name: if action == "apply_preset" {
                    "net.apply_preset"
                } else {
                    "net.set_config"
                },
                required_tier: AccessTier::ElevatedBatch,
                approve: true,
                target_paths: std::slice::from_ref(&net_local_p),
                requires_safelist: false,
            },
        )?;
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
            crate::services::cleanup_disabled_network_artifacts(&simulated_net, out_dir)
        } else {
            (Value::Null, Value::Null, false)
        };

    let hot_reload = if mutated {
        signal_hot_reload(main_dir)
    } else {
        maint_core::to_json_value(ReloadFalsePair {
            user: false,
            sys: false,
        })
        .unwrap_or(Value::Null)
    };
    maint_core::to_json_value(NetMutateReply {
        ok: true,
        action,
        dry_run: !mutated,
        persisted: mutated,
        network_local_path: net_local_p.display().to_string(),
        network_profile: &simulated_net.profile,
        ports_config_written: mutated && ports_changed,
        doh_config_written: mutated && doh_changed,
        proxy_cleanup: proxy_cleanup_val,
        port_proxy_cleanup: port_proxy_cleanup_val,
        tz_baseline_restored,
        hot_reload_signaled: hot_reload,
    })
    .map_err(|e| DispatchErr::Protocol(-32603, e.to_string()))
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
        maint_core::to_json_value(&simulated_net.profile).map_err(MaintError::from)?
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
            maint_core::to_json_value(&simulated_net.ports).map_err(MaintError::from)?,
        ));
    }
    if doh_changed {
        net_patches.push((
            "/doh".to_owned(),
            maint_core::to_json_value(&simulated_net.doh).map_err(MaintError::from)?,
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
            maint_core::to_json_value(&simulated_pol.process_families).map_err(MaintError::from)?;
        let _ = maint_core::pool::update_policy_local_overlay(
            main_dir,
            &[("process_families", pf_val)],
        )?;
    }
    Ok(())
}
