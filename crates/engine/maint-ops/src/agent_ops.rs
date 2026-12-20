use crate::governance_gate::{OpsMutationGateReq, authorize_ops_mutation_with_policy_req};
use maint_core::capabilities::{InitReport, NetworkInitMode, init_maint_home_with_network};
use maint_core::config::{Policy, catalog, local_overlay_path};
use maint_core::discovery::MaintHomeResolution;
#[cfg(windows)]
use maint_core::rules::RuleMatcherSpec;
use maint_core::rules::{AutoGcPathRuleSpec, validate_zones_rules_and_autogc};
use maint_core::sync::{read_json_no_bom, write_atomic_utf8};
use maint_core::{AccessTier, HomePaths, MaintError};
#[cfg(windows)]
use maint_observe::clean_catalog::{
    build_host_path_env, effective_recognition_zones, effective_registered_rules_cow,
};
use maint_observe::facade::{CapabilitiesInput, build_capabilities_payload as build_cap_facade};
#[cfg(windows)]
use maint_observe::probe_engine::{discover_autogc_candidate_paths, preview_mcp_probe};
use serde::Serialize;
use serde_json::Value;
use std::path::{Path, PathBuf};

#[cfg(not(windows))]
#[derive(Serialize)]
struct UnsupportedPlatformReply {
    ok: bool,
    supported: bool,
    platform: &'static str,
    reason: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PersistAutogcPathsReply<'a, R: Serialize> {
    ok: bool,
    dry_run: bool,
    persisted: bool,
    policy_local_path: String,
    custom_autogc_rules: &'a [R],
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ZonesListSummaryReply<'a, Z: Serialize, R: Serialize, A: Serialize> {
    ok: bool,
    effective_zone_count: usize,
    effective_rule_count: usize,
    custom_zones: &'a [Z],
    custom_rules: &'a [R],
    custom_autogc_rules: &'a [A],
}

#[derive(Serialize)]
struct DiscoverAutogcReply<S: Serialize> {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    supported: Option<bool>,
    count: usize,
    suggestions: S,
    #[serde(skip_serializing_if = "Option::is_none")]
    platform: Option<&'static str>,
}

#[cfg(windows)]
pub use maint_win32::{discover_resident_daemons, trigger_daemon_reload_and_verify};

/// Neutral initialization profile preset for `maint init --discover --profile neutral|workstation|server`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum InitProfilePreset {
    #[default]
    Neutral,
    Workstation,
    Server,
}

impl InitProfilePreset {
    pub fn parse(raw: Option<&str>) -> maint_core::error::Result<Self> {
        match raw
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_ascii_lowercase)
            .as_deref()
        {
            None | Some("neutral") => Ok(Self::Neutral),
            Some("workstation") => Ok(Self::Workstation),
            Some("server") => Ok(Self::Server),
            Some(other) => Err(MaintError::InvalidConfig(format!(
                "unknown init profile `{other}` (expected neutral|workstation|server)"
            ))),
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Neutral => "neutral",
            Self::Workstation => "workstation",
            Self::Server => "server",
        }
    }
}

/// Initialize `<main_dir>/config` with a neutral baseline plus optional `--discover --profile neutral|workstation|server`.
pub fn run_init_with_profile(
    main_dir: &Path,
    registry: &maint_core::capabilities::CapabilityRegistry,
    profile: InitProfilePreset,
    net_mode: NetworkInitMode,
    force: bool,
) -> maint_core::error::Result<InitReport> {
    let mut rep = init_maint_home_with_network(main_dir, registry, force, net_mode)?;
    if profile == InitProfilePreset::Neutral {
        return Ok(rep);
    }
    let pol_path = HomePaths::new(main_dir).policy();
    if !pol_path.is_file() {
        return Ok(rep);
    }
    let mut pol: Policy = read_json_no_bom(&pol_path)?;
    match profile {
        InitProfilePreset::Neutral => {}
        InitProfilePreset::Workstation => {
            pol.autogc.auto_safe_tier1 = true;
            pol.governance_runtime.default_preset = "agent_sandbox".to_owned();
        }
        InitProfilePreset::Server => {
            pol.autogc.auto_safe_tier1 = true;
            pol.governance_runtime.default_preset = "headless_server".to_owned();
            pol.mcp.profile = "core".to_owned();
        }
    }
    pol.validate()?;
    let body = format!("{}\n", maint_core::to_pretty_json(&pol)?);
    write_atomic_utf8(&pol_path, &body)?;
    let p_str = pol_path.display().to_string();
    if !rep.written_files.contains(&p_str) {
        rep.written_files.push(p_str);
    }
    Ok(rep)
}

/// Build resident daemon status payload via the active platform's [`maint_core::DaemonControlPort`].
#[must_use]
pub fn build_daemon_status_payload(main_dir: &Path, out_dir: &Path) -> Value {
    maint_core::platform_ports()
        .daemon_control
        .build_daemon_status_payload(main_dir, out_dir)
}

#[cfg(not(windows))]
pub fn trigger_daemon_reload_and_verify(
    _main_dir: &Path,
    _out_dir: &Path,
) -> maint_core::error::Result<Value> {
    Ok(maint_core::to_json_value(UnsupportedPlatformReply {
        ok: true,
        supported: false,
        platform: maint_core::platform_ports().identity.id,
        reason: "resident daemon hot-reload requires native daemon adapter",
    })?)
}

/// Read live Open Bus `(telemetryPushEndpoint, telemetryPipeName)` from `daemon-user-state.json`.
#[must_use]
pub fn read_live_telemetry_binding(out_dir: &Path) -> (Option<String>, Option<String>) {
    maint_observe::facade::read_live_telemetry_binding(out_dir)
}

#[must_use]
pub fn build_capabilities_payload_for_home(
    home_res: &MaintHomeResolution,
    out_dir: &Path,
) -> Value {
    build_cap_facade(&CapabilitiesInput {
        main_dir: &home_res.main_dir,
        out_dir,
        home_source: home_res.source,
        initialized: home_res.initialized,
        include_open_bus: true,
        include_mcp_snippet: true,
    })
}

#[must_use]
pub fn resolve_setup_dir(
    cli_dir: Option<PathBuf>,
    net_cfg: Option<&maint_core::config::NetworkConfig>,
    main_dir: &Path,
) -> PathBuf {
    cli_dir.unwrap_or_else(|| {
        net_cfg.map_or_else(
            || {
                let root = PathBuf::from(maint_core::config::expand_env_vars(
                    maint_core::config::catalog::default_network_root_expr(),
                ));
                maint_core::ProxySetupPaths::new(&root).setup_dir()
            },
            |n| n.resolved_proxy_setup_dir_in(main_dir),
        )
    })
}

#[must_use]
pub fn build_capabilities_payload(main_dir: &Path, out_dir: &Path) -> Value {
    let exe_p = std::env::current_exe().ok();
    let mut home_res = maint_core::discovery::resolve_maint_home(Some(main_dir), exe_p.as_deref());
    home_res.out_dir = out_dir.to_path_buf();
    build_capabilities_payload_for_home(&home_res, out_dir)
}

#[derive(Debug, Clone)]
pub enum ZonesOp {
    List,
    Probe {
        path: PathBuf,
        mode: String,
        min_age_days: u32,
    },
    DiscoverAutogc {
        limit: usize,
    },
    RegisterAutogc {
        json_file: PathBuf,
    },
    UnregisterAutogc {
        id: String,
    },
}

fn persist_autogc_paths_if_approved(
    main_dir: &Path,
    pol: &Policy,
    next_ag: &[AutoGcPathRuleSpec],
    dry_run: bool,
    approve: bool,
) -> anyhow::Result<Value> {
    let mutated = !dry_run && approve;
    let base_p = main_dir.join(catalog::REL_POLICY_JSON);
    let local_p = if mutated {
        let _receipt = authorize_ops_mutation_with_policy_req(
            pol,
            Some(&maint_core::resolve_out_dir_from_home(main_dir, None)),
            OpsMutationGateReq {
                ctx: None,
                action_name: "zones.mutate",
                required_tier: AccessTier::ReversibleLocal,
                approve: true,
                target_paths: &[],
                requires_safelist: false,
            },
        )?;
        maint_core::pool::update_policy_local_overlay(
            main_dir,
            &[(
                "registered_autogc_paths",
                maint_core::to_json_value(next_ag)?,
            )],
        )?
    } else {
        local_overlay_path(&base_p).unwrap_or_else(|| main_dir.join(catalog::REL_POLICY_LOCAL_JSON))
    };
    if mutated {
        let _ = crate::config::signal_daemons_reload_json(main_dir, pol);
    }
    Ok(maint_core::to_json_value(PersistAutogcPathsReply {
        ok: true,
        dry_run: !mutated,
        persisted: mutated,
        policy_local_path: local_p.display().to_string(),
        custom_autogc_rules: next_ag,
    })?)
}

pub fn execute_zones_op(
    action: ZonesOp,
    main_dir: &Path,
    dry_run: bool,
    approve: bool,
) -> anyhow::Result<Value> {
    let pol = maint_core::config_plane::global_config_plane_pool()
        .snapshot_for(main_dir)?
        .policy;
    let out: Value = match action {
        ZonesOp::List => {
            #[cfg(windows)]
            let (zone_cnt, rule_cnt) = (
                effective_recognition_zones(&pol).len(),
                effective_registered_rules_cow(&pol).len(),
            );
            #[cfg(not(windows))]
            let (zone_cnt, rule_cnt) = (
                maint_core::rules::builtin_recognition_zones(&Default::default()).len()
                    + pol.registered_zones.len(),
                pol.registered_rules.len(),
            );
            maint_core::to_json_value(ZonesListSummaryReply {
                ok: true,
                effective_zone_count: zone_cnt,
                effective_rule_count: rule_cnt,
                custom_zones: &pol.registered_zones,
                custom_rules: &pol.registered_rules,
                custom_autogc_rules: &pol.registered_autogc_paths,
            })?
        }
        ZonesOp::Probe {
            path,
            mode,
            min_age_days,
        } => {
            #[cfg(windows)]
            {
                let matcher = if min_age_days > 0 {
                    RuleMatcherSpec::AgedEntries {
                        min_age_days,
                        exclude_regex: String::new(),
                        stale_swap_vhdx_hours: None,
                    }
                } else {
                    RuleMatcherSpec::DirSize
                };
                let path_str = path.to_string_lossy();
                let prev =
                    preview_mcp_probe(&pol, &mode, None, None, Some(&path_str), Some(&matcher))?;
                maint_core::to_json_value(prev)?
            }
            #[cfg(not(windows))]
            {
                let _ = (path, mode, min_age_days);
                maint_core::to_json_value(UnsupportedPlatformReply {
                    ok: false,
                    supported: false,
                    platform: maint_core::platform_ports().identity.id,
                    reason: "zone probe requires full-scanners platform adapter",
                })?
            }
        }
        ZonesOp::DiscoverAutogc { limit } => {
            #[cfg(windows)]
            {
                let suggestions = discover_autogc_candidate_paths(&pol, limit);
                let count = suggestions.len();
                maint_core::to_json_value(DiscoverAutogcReply {
                    ok: true,
                    supported: None,
                    count,
                    suggestions,
                    platform: None,
                })?
            }
            #[cfg(not(windows))]
            {
                let _ = limit;
                maint_core::to_json_value(DiscoverAutogcReply {
                    ok: true,
                    supported: Some(false),
                    count: 0,
                    suggestions: &[] as &[()],
                    platform: Some(maint_core::platform_ports().identity.id),
                })?
            }
        }
        ZonesOp::RegisterAutogc { json_file } => {
            let spec: AutoGcPathRuleSpec = read_json_no_bom(&json_file)?;
            let mut next_ag = pol.registered_autogc_paths.clone();
            next_ag.retain(|r| !r.id.eq_ignore_ascii_case(&spec.id));
            next_ag.push(spec);
            #[cfg(windows)]
            let env_opt = Some(build_host_path_env(&pol));
            #[cfg(not(windows))]
            let env_opt: Option<maint_core::rules::HostPathEnv> = None;
            let mut sim = (*pol).clone();
            sim.registered_autogc_paths = next_ag.clone();
            sim.validate()?;
            validate_zones_rules_and_autogc(
                &sim.registered_zones,
                &sim.registered_rules,
                &sim.registered_autogc_paths,
                env_opt.as_ref(),
                |p| sim.is_protected_path(p),
            )?;
            persist_autogc_paths_if_approved(main_dir, &pol, &next_ag, dry_run, approve)?
        }
        ZonesOp::UnregisterAutogc { id } => {
            let mut next_ag = pol.registered_autogc_paths.clone();
            next_ag.retain(|r| !r.id.eq_ignore_ascii_case(&id));
            persist_autogc_paths_if_approved(main_dir, &pol, &next_ag, dry_run, approve)?
        }
    };
    Ok(out)
}
