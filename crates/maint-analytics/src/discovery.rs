use maint_core::capabilities::{
    build_capability_registry, parse_wslconfig_settings, CapabilityRegistry, DiscoveredAgentStore,
    DiscoveredVolume, GpuCapability, NetworkManagementDisclosure, ProbeSnapshot, ProxyCapability,
    WindowsOptimizationCapability,
};
use maint_core::config::{
    default_agent_catalog_doc, expand_env_vars, AdapterOverrideSpec, AgentAdapterSpec,
    ContextGovCfg, InferenceGovCfg, MemoryBridgeCfg, MonitoredPluginSpec, Policy, WslGovCfg,
};
use maint_core::discovery::{resolve_maint_home, resolve_out_dir_from_home};
use maint_core::sync::{read_json_no_bom, write_atomic_utf8};
use maint_core::FastHashMap;
use maint_win32::dxgi_gpu::query_video_adapters_fast;
use maint_win32::filesystem_ntfs::query_fixed_volumes;
use maint_win32::memory_pdh::{any_process_matches_ci, snapshot_processes_soa, ProcessTableSoA};
use maint_win32::network_win::query_tcp_table;
use maint_win32::nvml::query_nvidia_nvml;
use maint_win32::os_env::{decode_win_cli_bytes, run_hidden_capture};
use maint_win32::sys_info::{
    find_path_executables, query_active_power_scheme_name, query_defender_telemetry,
    query_os_readiness_telemetry,
};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Parse `go env -w` key-value lines into `go_cache` / `go_mod_cache` entries when missing from process env.
pub(crate) fn parse_go_env_text(raw: &str, out: &mut BTreeMap<String, String>) {
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let body = trimmed.strip_prefix("set ").unwrap_or(trimmed).trim();
        let Some((k, v)) = body.split_once('=') else {
            continue;
        };
        let key = match k.trim() {
            "GOCACHE" => "go_cache",
            "GOMODCACHE" => "go_mod_cache",
            _ => continue,
        };
        let val = v.trim().trim_matches('"').trim_matches('\'').trim();
        if !val.is_empty() && !out.contains_key(key) {
            out.insert(key.to_owned(), val.to_owned());
        }
    }
}

/// Probe dynamic toolchain cache environment overrides without spawning subprocesses.
#[must_use]
pub fn probe_tool_cache_paths() -> BTreeMap<String, String> {
    let mut tool_cache_paths: BTreeMap<String, String> = BTreeMap::new();
    for spec in maint_core::config::catalog::TOOLCHAIN_CACHE_ENV_KEYS {
        if let Ok(val) = std::env::var(spec.env_var) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                tool_cache_paths.insert(spec.cache_key.to_owned(), trimmed.to_owned());
            }
        }
    }
    if !tool_cache_paths.contains_key("go_cache") || !tool_cache_paths.contains_key("go_mod_cache")
    {
        if let Ok(appdata) = std::env::var("APPDATA") {
            let go_env = Path::new(appdata.trim()).join("go").join("env");
            if go_env.is_file() {
                if let Ok(raw) = std::fs::read_to_string(&go_env) {
                    parse_go_env_text(&raw, &mut tool_cache_paths);
                }
            }
        }
    }
    tool_cache_paths
}

/// Parse UTF-16LE (default `wsl.exe --list --quiet`) or UTF-8 stdout into clean distro names.
#[must_use]
pub fn parse_wsl_distro_list(raw: &[u8]) -> Vec<String> {
    let text = if raw.len() >= 2 && ((raw[0] == 0xFF && raw[1] == 0xFE) || raw.contains(&0)) {
        let slice = if raw.starts_with(&[0xFF, 0xFE]) {
            &raw[2..]
        } else {
            raw
        };
        let u16s: Vec<u16> = slice
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16_lossy(&u16s)
    } else {
        decode_win_cli_bytes(raw)
    };
    text.lines()
        .map(|l| maint_core::strip_utf8_bom(l.trim()))
        .filter(|l| !l.is_empty() && !l.contains("has no installed distributions"))
        .map(ToOwned::to_owned)
        .collect()
}

/// Probe installed WSL distributions on this machine without hardcoding `"Ubuntu"`.
#[must_use]
pub fn discover_wsl_distros() -> Vec<String> {
    let Ok(out) = run_hidden_capture(
        maint_core::config::catalog::EXE_WSL,
        &["--list", "--quiet"],
        None,
    ) else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    parse_wsl_distro_list(&out.stdout)
}

/// Resolve `"auto"` or empty WSL distro name against discovered installations.
#[must_use]
pub fn resolve_wsl_distro(configured: &str) -> Option<String> {
    let trimmed = configured.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("auto") {
        discover_wsl_distros().into_iter().next()
    } else {
        Some(trimmed.to_owned())
    }
}

/// Probe host capabilities (volumes, GPU, WSL, proxy stack, AI agent stores, memory bridge) cleanly.
#[must_use]
pub fn probe_capabilities(
    explicit_home: Option<&Path>,
    explicit_out_dir: Option<&Path>,
) -> CapabilityRegistry {
    let exe_p = std::env::current_exe().ok();
    let res = resolve_maint_home(explicit_home, exe_p.as_deref());
    let policy = maint_core::pool::global_policy_pool()
        .snapshot_for(&res.main_dir)
        .ok()
        .map(|s| s.policy);
    let out_dir = resolve_out_dir_from_home(&res.main_dir, explicit_out_dir);
    let sys_drv = policy.as_deref().map_or_else(
        || Policy::default().resolved_system_drive(),
        Policy::resolved_system_drive,
    );

    let home_dir = PathBuf::from(std::env::var("USERPROFILE").unwrap_or_default());
    let cat_doc = maint_core::cached_agent_catalog(&res.main_dir)
        .map(|arc| (*arc).clone())
        .unwrap_or_else(|_| default_agent_catalog_doc().clone());

    // Run disjoint hardware, process/TCP, WSL/OS/Defender, and toolchain/store discovery lanes concurrently.
    let (
        (volumes, wsl_distros),
        (gpu, toolchains, tool_cache_paths),
        (procs_soa, tcp_rows),
        (defender, os_ready, active_power_scheme, agent_stores),
    ) = std::thread::scope(|s| {
        let sys_drv_ref = sys_drv.as_str();
        let main_dir_ref = &res.main_dir;
        let home_dir_ref = &home_dir;
        let cat_doc_ref = &cat_doc;
        let pol_ref = policy.as_deref();

        let h_vol = s.spawn(move || {
            let vols: Vec<DiscoveredVolume> = query_fixed_volumes()
                .into_iter()
                .map(|v| {
                    let is_sys = v.drive.eq_ignore_ascii_case(sys_drv_ref);
                    let fs_low = v.fs.to_ascii_lowercase();
                    let root_p = PathBuf::from(format!("{}\\", v.drive));
                    let is_dev_drive = fs_low == "refs"
                        || maint_win32::wof::query_is_persistent_dev_volume(&root_p) == Some(true);
                    DiscoveredVolume {
                        is_dev_drive,
                        is_system: is_sys,
                        drive: v.drive,
                        filesystem: v.fs,
                        size_gb: v.size_gb,
                        free_gb: v.free_gb,
                    }
                })
                .collect();
            (vols, discover_wsl_distros())
        });

        let h_gpu = s.spawn(move || {
            let nv = query_nvidia_nvml();
            let adapters = query_video_adapters_fast();
            let gpu = GpuCapability {
                present: nv.is_some() || !adapters.is_empty(),
                adapter_names: adapters.into_iter().map(|a| a.name).collect(),
                nvml_available: nv.is_some(),
            };
            let found_bins = find_path_executables(maint_core::config::catalog::TOOLCHAIN_PROBES);
            let mut toolchains: Vec<String> = maint_core::config::catalog::TOOLCHAIN_PROBES
                .iter()
                .filter(|&&tool| found_bins.get(tool).is_some_and(|paths| !paths.is_empty()))
                .map(|&tool| tool.to_owned())
                .collect();
            toolchains.sort();
            (gpu, toolchains, probe_tool_cache_paths())
        });

        let h_proc = s.spawn(|| {
            let procs = snapshot_processes_soa();
            let (tcp_rows, _) = query_tcp_table();
            (procs, tcp_rows)
        });

        let defender = query_defender_telemetry();
        let os_ready = query_os_readiness_telemetry();
        let power = query_active_power_scheme_name();
        let mut stores: Vec<DiscoveredAgentStore> = cat_doc_ref
            .adapters
            .iter()
            .filter_map(|ad| {
                let first_raw = ad.store_paths.first()?;
                let expanded = expand_home_rel_probe(first_raw, home_dir_ref);
                let present = ad
                    .store_paths
                    .iter()
                    .any(|raw| expand_home_rel_probe(raw, home_dir_ref).is_dir());
                Some(DiscoveredAgentStore {
                    id: ad.id.clone(),
                    present,
                    path: expanded.display().to_string(),
                })
            })
            .collect();
        if let Some(pol) = pol_ref {
            for ad in &pol.agent_adapters {
                if !ad.enabled || ad.id.trim().is_empty() {
                    continue;
                }
                if stores
                    .iter()
                    .any(|s| s.id.eq_ignore_ascii_case(ad.id.trim()))
                {
                    continue;
                }
                if let Some(first_raw) = ad.store_paths.first() {
                    let expanded = PathBuf::from(maint_core::config::expand_env_vars(first_raw));
                    let present = ad.store_paths.iter().any(|raw| {
                        PathBuf::from(maint_core::config::expand_env_vars(raw)).is_dir()
                    });
                    stores.push(DiscoveredAgentStore {
                        id: ad.id.trim().to_owned(),
                        present,
                        path: expanded.display().to_string(),
                    });
                }
            }
        }
        let _ = main_dir_ref;

        let vol_res = h_vol.join().unwrap_or_default();
        let gpu_res = h_gpu
            .join()
            .unwrap_or_else(|_| (GpuCapability::default(), Vec::new(), Default::default()));
        let proc_res = h_proc.join().unwrap_or_default();
        (
            vol_res,
            gpu_res,
            proc_res,
            (defender, os_ready, power, stores),
        )
    });
    let net_cfg_opt = maint_core::global_config_plane_pool()
        .snapshot_for(&res.main_dir)
        .ok()
        .map(|s| s.network);
    let ports_present = net_cfg_opt
        .as_ref()
        .is_some_and(|nc| nc.is_ports_configured());
    let bridge_present = net_cfg_opt.as_ref().is_some_and(|nc| {
        let sdir = nc.resolved_proxy_setup_dir_in(&res.main_dir);
        let root_d = sdir.parent().unwrap_or(&sdir);
        nc.profile
            .supervisor_policy
            .bridge_exe_candidates
            .iter()
            .any(|raw| {
                let expanded = expand_env_vars(
                    &raw.replace("%PROXY_SETUP%", &sdir.display().to_string())
                        .replace("%PROXY_ROOT%", &root_d.display().to_string()),
                );
                !expanded.trim().is_empty() && Path::new(expanded.trim()).is_file()
            })
    });
    let proxy_detected = net_cfg_opt.as_ref().is_some_and(|nc| {
        !nc.profile.upstream_process_names.is_empty()
            && procs_soa.names_lower.iter().any(|n| {
                let nl = n.as_str();
                nc.profile
                    .upstream_process_names
                    .iter()
                    .any(|u| nl.contains(&u.trim().to_ascii_lowercase()))
            })
    });
    let proxy_enabled = net_cfg_opt.as_ref().is_some_and(|nc| nc.profile.enabled);
    let proxy_stack = ProxyCapability {
        configured: proxy_enabled && ports_present,
        ports_json_present: ports_present,
        bridge_exe_present: bridge_present,
        proxy_detected,
    };

    let (tcp_rows, _) = (tcp_rows, ());
    let discovered_listeners = collect_observed_listeners_pairs(
        procs_soa
            .pids
            .iter()
            .copied()
            .zip(procs_soa.names.iter().map(|n| n.as_str())),
        &tcp_rows,
    );
    let ports_cfg_opt = net_cfg_opt
        .as_ref()
        .filter(|nc| nc.is_ports_configured())
        .map(|nc| &nc.ports);
    let port_map = maint_core::NormalizedPortMap::from_ports_and_observed(
        ports_cfg_opt,
        &discovered_listeners,
    );
    let port_summary = port_map.summary();
    let mut detected_proxy_apps = Vec::new();
    for ep in &port_summary.detected_proxy_endpoints {
        let tag = format!("{} ({}/{})", ep.label, ep.port, ep.protocol);
        if !detected_proxy_apps.contains(&tag) {
            detected_proxy_apps.push(tag);
        }
    }
    let listening_ports_sample: Vec<String> = discovered_listeners
        .iter()
        .take(16)
        .map(|(port, pname, exp)| format!("{port}({pname}/{exp})"))
        .collect();
    let listener_cnt = discovered_listeners.len();
    let currently_managed = proxy_enabled;
    let disclosure_needed = !currently_managed
        && net_cfg_opt
            .as_ref()
            .is_none_or(|nc| nc.profile.managed_by_user.is_none());
    let active_preset = net_cfg_opt.as_ref().map_or_else(
        || "neutral".to_owned(),
        |nc| {
            let pr = nc.profile.preset.trim();
            if pr.is_empty() {
                "neutral".to_owned()
            } else {
                pr.to_owned()
            }
        },
    );
    let network_disclosure = NetworkManagementDisclosure {
        disclosure_needed,
        currently_managed,
        ports_config_present: ports_present,
        active_preset,
        detected_listeners_count: listener_cnt,
        listening_ports_sample,
        available_presets: vec![
            "neutral".to_owned(),
            "auto_proxy".to_owned(),
            "local_ports".to_owned(),
            "proxypair_doh".to_owned(),
        ],
        detected_proxy_apps,
        normalized_categories: port_summary.categories,
        recommended_protocols: vec![
            "http".to_owned(),
            "socks5".to_owned(),
            "mixed".to_owned(),
            "dns".to_owned(),
            "tcp".to_owned(),
            "udp".to_owned(),
        ],
        prompt_summary: format!(
            "First-install notice / 首次安装公示: detected {listener_cnt} active listening port(s) and normalized them internally. Default remains neutral (zero Clash/third-party assumptions; inactive probe still builds the internal O(1) NormalizedPortMap); choose generic auto-detect+TZ sync or custom bands via `maint init --network-mode managed|skip|preset` (--network-preset auto_proxy|local_ports|proxypair_doh) or MCP `maint_net_config`."
        ),
        discovered_listeners,
    };

    let memory_bridge_available = policy
        .as_ref()
        .is_some_and(|p| p.resolved_memory_bridge_script(&res.main_dir).is_some());

    let mem_comp_running = procs_soa
        .names_lower
        .iter()
        .any(|n| n.as_str().starts_with("memory compression"));
    let wslconfig_path = home_dir.join(".wslconfig");
    let wsl_config_present = wslconfig_path.is_file();
    let (wsl_auto_memory_reclaim, wsl_sparse_vhd_configured) = if wsl_config_present {
        std::fs::read_to_string(&wslconfig_path)
            .map(|raw| parse_wslconfig_settings(&raw))
            .unwrap_or((None, None))
    } else {
        (None, None)
    };
    let windows_optimization = WindowsOptimizationCapability {
        defender_rtp_enabled: defender.rtp_enabled,
        dev_drive_protection: defender.dev_drive_protection,
        defender_exclusion_paths_count: defender.exclusion_paths_count,
        memory_compression_running: mem_comp_running,
        wsl_config_present,
        wsl_auto_memory_reclaim,
        wsl_sparse_vhd_configured,
        long_paths_enabled: os_ready.long_paths_enabled,
        developer_mode_enabled: os_ready.developer_mode_enabled,
        pending_reboot: os_ready.pending_reboot,
        active_power_scheme,
    };

    build_capability_registry(ProbeSnapshot {
        maint_home: res.main_dir,
        home_source: res.source.to_owned(),
        out_dir,
        system_drive: sys_drv,
        volumes,
        wsl_distros,
        gpu,
        proxy_stack,
        agent_stores,
        memory_bridge_available,
        toolchains,
        windows_optimization,
        tool_cache_paths,
        network_disclosure,
    })
}

/// Expand an adapter store/rollout path containing `%APPDATA%`, `~/`, or environment variables.
#[must_use]
pub fn expand_adapter_path(raw: &str, home: &Path, roam_app: &Path) -> PathBuf {
    let trimmed = raw.trim();
    if trimmed.contains("%APPDATA%") || trimmed.contains("%appdata%") {
        let rep = trimmed
            .replace("%APPDATA%", &roam_app.to_string_lossy())
            .replace("%appdata%", &roam_app.to_string_lossy());
        return maint_core::expand_home_and_env(&rep, home);
    }
    maint_core::expand_home_and_env(trimmed, home)
}

fn apply_adapter_overrides(
    adapters: &mut Vec<AgentAdapterSpec>,
    overrides: &BTreeMap<String, AdapterOverrideSpec>,
) {
    if overrides.is_empty() {
        return;
    }
    adapters.retain_mut(|ad| {
        let Some((_, ov)) = overrides
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(&ad.id))
        else {
            return true;
        };
        if ov.enabled == Some(false) {
            return false;
        }
        if let Some(en) = ov.enabled {
            ad.enabled = en;
        }
        if let Some(lzx) = ov.lzx_compress_enabled {
            ad.lzx_compress_enabled = lzx;
        }
        if let Some(d) = ov.archive_compact_days {
            ad.archive_compact_days = d;
        }
        if let Some(d) = ov.archive_prune_days {
            ad.archive_prune_days = d;
        }
        if let Some(d) = ov.log_prune_days {
            ad.log_prune_days = d;
        }
        if let Some(ref comp) = ov.compression {
            ad.compression = Some(comp.clone());
        }
        if !ov.reclaim_rule_overrides.is_empty() {
            ad.reclaim_rules.retain_mut(|rule| {
                let Some((_, r_ov)) = ov
                    .reclaim_rule_overrides
                    .iter()
                    .find(|(rk, _)| rk.eq_ignore_ascii_case(&rule.id))
                else {
                    return true;
                };
                if r_ov.enabled == Some(false) {
                    return false;
                }
                if let Some(age) = r_ov.min_age_days {
                    rule.min_age_days = age;
                }
                if let Some(bytes) = r_ov.min_bytes {
                    rule.min_bytes = bytes;
                }
                if let Some(safe) = r_ov.safe_auto {
                    rule.safe_auto = safe;
                }
                if let Some(req_d) = r_ov.require_distilled_backup {
                    rule.require_distilled_backup = req_d;
                }
                if let Some(ref ak) = r_ov.action_kind {
                    rule.action_kind = ak.clone();
                }
                if let Some(ref excl) = r_ov.exclude_globs {
                    rule.exclude_globs = excl.clone();
                }
                true
            });
        }
        for extra in &ov.extra_reclaim_rules {
            if let Some(slot) = ad
                .reclaim_rules
                .iter_mut()
                .find(|r| r.id.eq_ignore_ascii_case(&extra.id))
            {
                *slot = extra.clone();
            } else {
                ad.reclaim_rules.push(extra.clone());
            }
        }
        true
    });
}

/// Resolve active agent adapters strictly from `policy.agent_adapters` when non-empty,
/// or automatically discover present built-in catalog adapters under `session_governance.adapter_discovery_mode = "auto_present_readonly"`.
#[must_use]
pub fn resolve_effective_adapters_for_home(
    policy: Option<&Policy>,
    home: &Path,
    roam_app: &Path,
    main_dir: Option<&Path>,
) -> Vec<AgentAdapterSpec> {
    let cat_doc = main_dir
        .and_then(|d| maint_core::cached_agent_catalog(d).ok())
        .map(|arc| (*arc).clone())
        .unwrap_or_else(|| default_agent_catalog_doc().clone());
    let configured = policy.map(|p| p.agent_adapters.as_slice()).unwrap_or(&[]);
    let mut out: Vec<AgentAdapterSpec> = if !configured.is_empty() {
        configured
            .iter()
            .filter(|a| a.enabled)
            .cloned()
            .map(|mut a| {
                if let Some(base) = cat_doc
                    .adapters
                    .iter()
                    .find(|d| d.id.eq_ignore_ascii_case(&a.id))
                {
                    if a.parser.is_none() {
                        a.parser = base.parser.clone();
                    }
                    if a.compression.is_none() {
                        a.compression = base.compression.clone();
                    }
                    if a.reclaim_rules.is_empty() {
                        a.reclaim_rules = base.reclaim_rules.clone();
                    }
                }
                a
            })
            .collect()
    } else {
        let auto_present = policy.is_none_or(|p| p.session_governance.is_auto_present_readonly());
        if !auto_present || home.as_os_str().is_empty() {
            return Vec::new();
        }
        cat_doc
            .adapters
            .into_iter()
            .filter(|ad| {
                ad.enabled
                    && ad
                        .store_paths
                        .iter()
                        .chain(ad.archive_dirs.iter())
                        .any(|raw| expand_adapter_path(raw, home, roam_app).exists())
            })
            .collect()
    };

    if let Some(pol) = policy {
        apply_adapter_overrides(&mut out, &pol.session_governance.adapter_overrides);
    }
    out
}

/// Resolve active agent adapters from `policy.agent_adapters` (or auto-present host catalog via `%USERPROFILE%`/`%APPDATA%`).
#[must_use]
pub fn resolve_effective_adapters(policy: Option<&Policy>) -> Vec<AgentAdapterSpec> {
    let home = std::env::var("USERPROFILE")
        .map(PathBuf::from)
        .unwrap_or_default();
    let roam = std::env::var("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| home.join("AppData").join("Roaming"));
    resolve_effective_adapters_for_home(policy, &home, &roam, None)
}

/// Host discovery output for optional AI agents, context telemetry plugins, RTK, and memory bridges.
#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ExtensionDiscoveryReport {
    pub discovered_adapters: Vec<AgentAdapterSpec>,
    pub discovered_monitored_plugins: Vec<MonitoredPluginSpec>,
    pub context_config_dir: Option<String>,
    pub mcp_registry_dir: Option<String>,
    pub expected_mcp_servers: Vec<String>,
    pub rtk_detected: bool,
    pub rtk_config_dir: Option<String>,
    pub memory_bridge_script: Option<String>,
    pub dev_memory_projects_dir: Option<String>,
    pub inference_cache_db: Option<String>,
    pub process_families: BTreeMap<String, String>,
    pub wsl_ignored_daemon_args: Vec<String>,
    pub notes: Vec<String>,
}

/// Collect unique `(port, process_name, exposure_policy)` listeners from `(pid, process_name)` pairs.
fn collect_observed_listeners_pairs<'a>(
    procs: impl Iterator<Item = (u32, &'a str)>,
    tcp_rows: &[maint_win32::network_win::TcpRow],
) -> Vec<(u16, String, String)> {
    let proc_by_pid: FastHashMap<u32, &'a str> = procs.collect();
    let mut seen: std::collections::BTreeSet<(u16, String)> = std::collections::BTreeSet::new();
    let mut out = Vec::new();
    for r in tcp_rows.iter().filter(|r| r.state == 2 && r.local_port > 0) {
        let pname = proc_by_pid
            .get(&r.pid)
            .copied()
            .unwrap_or("system")
            .to_owned();
        if !seen.insert((r.local_port, pname.clone())) {
            continue;
        }
        let exposure = if r.local_addr == "127.0.0.1" || r.local_addr == "::1" {
            "LoopbackOnly".to_owned()
        } else {
            "LocalOrLan".to_owned()
        };
        out.push((r.local_port, pname, exposure));
    }
    out
}

/// Collect unique `(port, process_name, exposure_policy)` listeners from live process + TCP snapshots.
#[must_use]
pub fn collect_observed_listeners(
    procs: &ProcessTableSoA,
    tcp_rows: &[maint_win32::network_win::TcpRow],
) -> Vec<(u16, String, String)> {
    collect_observed_listeners_pairs(
        procs
            .pids
            .iter()
            .copied()
            .zip(procs.names.iter().map(|n| n.as_str())),
        tcp_rows,
    )
}

/// Build an internal O(1) [`maint_core::NormalizedPortMap`] from optional `ports.json` + live listeners.
#[must_use]
pub fn build_live_normalized_port_map(
    ports_cfg: Option<&maint_core::PortsConfig>,
    procs: Option<&ProcessTableSoA>,
    tcp_rows: Option<&[maint_win32::network_win::TcpRow]>,
) -> maint_core::NormalizedPortMap {
    let owned_tcp;
    let tcp_ref = match tcp_rows {
        Some(t) => t,
        None => {
            owned_tcp = query_tcp_table().0;
            &owned_tcp
        }
    };
    let owned_soa;
    let soa_ref = match procs {
        Some(p) => p,
        None => {
            owned_soa = snapshot_processes_soa();
            &owned_soa
        }
    };
    let observed = collect_observed_listeners(soa_ref, tcp_ref);
    maint_core::NormalizedPortMap::from_ports_and_observed(ports_cfg, &observed)
}

fn known_discoverable_adapters(main_dir: &Path) -> Vec<AgentAdapterSpec> {
    maint_core::cached_agent_catalog(main_dir)
        .map(|d| d.adapters.clone())
        .unwrap_or_else(|_| default_agent_catalog_doc().adapters.clone())
}

#[inline]
fn expand_home_rel_probe(raw: &str, home: &Path) -> PathBuf {
    maint_core::expand_home_and_env(raw, home)
}

/// Probe locally installed optional agent stores, context plugins, RTK, and memory bridges without modifying files.
#[must_use]
pub fn discover_suggested_extensions(
    home: &Path,
    main_dir: &Path,
    dev_drive_root: Option<&Path>,
) -> ExtensionDiscoveryReport {
    let mut rep = ExtensionDiscoveryReport::default();
    let localapp = std::env::var("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| home.join(r"AppData\Local"));
    let roamapp = std::env::var("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| home.join(r"AppData\Roaming"));

    for ad in known_discoverable_adapters(main_dir) {
        let present = ad
            .store_paths
            .iter()
            .chain(ad.archive_dirs.iter())
            .any(|raw| expand_home_rel_probe(raw, home).exists());
        if present {
            if ad.id == "antigravity" {
                rep.process_families
                    .insert("antigravity".to_owned(), "Antigravity".to_owned());
                rep.process_families
                    .insert("language_server".to_owned(), "Antigravity".to_owned());
            } else if ad.id == "magpie" {
                rep.process_families
                    .insert("magpie".to_owned(), "magpie".to_owned());
                rep.process_families
                    .insert("magpie-bun".to_owned(), "magpie".to_owned());
                rep.process_families
                    .insert("pf-serve-vulkan".to_owned(), "magpie".to_owned());
            }
            rep.discovered_adapters.push(ad);
        }
    }

    let gemini_cfg = home.join(r".gemini\config");
    if gemini_cfg.is_dir() {
        rep.context_config_dir = Some(r"%USERPROFILE%\.gemini\config".to_owned());
        struct BuiltinPluginProbe {
            id: &'static str,
            rel_dir: &'static str,
            dir_env: &'static str,
            server_key: &'static str,
            max_rule_bytes: u64,
            forbidden_eager_tools: &'static [&'static str],
            expected_server: &'static str,
        }
        const BUILTIN_PLUGINS: &[BuiltinPluginProbe] = &[
            BuiltinPluginProbe {
                id: "agy-fast",
                rel_dir: r"plugins\agy-fast",
                dir_env: r"%USERPROFILE%\.gemini\config\plugins\agy-fast",
                server_key: "fast",
                max_rule_bytes: 6500,
                forbidden_eager_tools: &[],
                expected_server: "agy-fast_fast",
            },
            BuiltinPluginProbe {
                id: "dev-memory",
                rel_dir: r"plugins\dev-memory",
                dir_env: r"%USERPROFILE%\.gemini\config\plugins\dev-memory",
                server_key: "devmem",
                max_rule_bytes: 1600,
                forbidden_eager_tools: &["devmem_supersede", "devmem_stats"],
                expected_server: "dev-memory_devmem",
            },
        ];
        for p in BUILTIN_PLUGINS {
            if gemini_cfg.join(p.rel_dir).is_dir() {
                rep.discovered_monitored_plugins.push(MonitoredPluginSpec {
                    id: p.id.to_owned(),
                    kind: "mcp_plugin".to_owned(),
                    dir: p.dir_env.to_owned(),
                    mcp_config_rel: "mcp_config.json".to_owned(),
                    server_key: p.server_key.to_owned(),
                    rules_rel: r"rules\AGENTS.md".to_owned(),
                    max_rule_bytes: p.max_rule_bytes,
                    forbidden_eager_tools: p
                        .forbidden_eager_tools
                        .iter()
                        .map(|s| (*s).to_owned())
                        .collect(),
                    enabled: true,
                });
                rep.expected_mcp_servers.push(p.expected_server.to_owned());
            }
        }
    }
    let magpie_cfg = home.join(r".config\magpie");
    if magpie_cfg.is_dir() {
        rep.mcp_registry_dir = Some(r"%USERPROFILE%\.config\magpie".to_owned());
        rep.expected_mcp_servers.push("magpie".to_owned());
    }
    rep.expected_mcp_servers.push("maint".to_owned());

    let rtk_roam = roamapp.join("rtk");
    let rtk_local = localapp.join("rtk");
    if rtk_roam.join("config.toml").is_file() || rtk_local.join("history.db").is_file() {
        rep.rtk_detected = true;
        rep.rtk_config_dir = Some(r"%APPDATA%\rtk".to_owned());
    }

    let bridge_rel = maint_core::config::catalog::REL_DEVMEM_BRIDGE;
    if main_dir.join(bridge_rel).is_file() {
        rep.memory_bridge_script = Some(bridge_rel.to_owned());
    }
    if let Some(drv) = dev_drive_root {
        let proj = drv.join(r"dev-memory\projects");
        if proj.is_dir() {
            rep.dev_memory_projects_dir = Some(proj.display().to_string());
        }
        for rel in [
            r"dev-memory\runtime\inference_cache.db",
            r"dev-memory\cache.db",
        ] {
            let dbp = drv.join(rel);
            if dbp.is_file() {
                rep.inference_cache_db = Some(dbp.display().to_string());
                break;
            }
        }
    }
    if any_process_matches_ci(&["vmmem*".to_owned()], &[]) {
        if let Some(distro) = resolve_wsl_distro("auto") {
            if let Ok(out) = run_hidden_capture(
                maint_core::config::catalog::EXE_WSL,
                &["-d", &distro, "--", "ps", "-eo", "args="],
                None,
            ) {
                if out.status.success() {
                    let ps_txt = decode_win_cli_bytes(&out.stdout).to_ascii_lowercase();
                    for marker in [
                        "/root/wsl-relay.mjs",
                        "/root/docker-shim.mjs",
                        "unattended-upgrade-shutdown",
                    ] {
                        if ps_txt.contains(marker)
                            && !rep.wsl_ignored_daemon_args.iter().any(|x| x == marker)
                        {
                            rep.wsl_ignored_daemon_args.push(marker.to_owned());
                        }
                    }
                }
            }
        }
    }
    rep.notes.push(format!(
        "discovered {} agent adapter(s), {} monitored plugin(s), rtk={}, memory_bridge={}, wsl_shims={}",
        rep.discovered_adapters.len(),
        rep.discovered_monitored_plugins.len(),
        rep.rtk_detected,
        rep.memory_bridge_script.is_some(),
        rep.wsl_ignored_daemon_args.len()
    ));
    rep
}

/// Merge newly discovered extensions into `config\policy.local.json` cleanly (idempotent unless `force=true`).
pub fn apply_discovered_extensions_to_local_overlay(
    main_dir: &Path,
    rep: &ExtensionDiscoveryReport,
    force: bool,
) -> maint_core::error::Result<bool> {
    let hp = maint_core::HomePaths::new(main_dir);
    let local_p = hp.policy_local();
    let current_pol = maint_core::global_policy_pool()
        .force_reload(main_dir)
        .map(|s| s.policy)
        .unwrap_or_default();
    let mut overlay: Value = if local_p.is_file() {
        read_json_no_bom(&local_p).unwrap_or_else(|_| json!({}))
    } else {
        json!({})
    };
    let Some(root_obj) = overlay.as_object_mut() else {
        return Ok(false);
    };
    let mut changed = false;

    if !rep.discovered_adapters.is_empty() && (force || current_pol.agent_adapters.is_empty()) {
        let mut merged = if force {
            Vec::new()
        } else {
            current_pol.agent_adapters.clone()
        };
        let mut seen: BTreeSet<String> = merged.iter().map(|a| a.id.to_ascii_lowercase()).collect();
        for cand in &rep.discovered_adapters {
            if seen.insert(cand.id.to_ascii_lowercase()) {
                merged.push(cand.clone());
            }
        }
        root_obj.insert("agent_adapters".to_owned(), serde_json::to_value(merged)?);
        changed = true;
    }

    if !rep.process_families.is_empty() {
        let mut fams = current_pol.process_families.clone();
        let before = fams.len();
        for (k, v) in &rep.process_families {
            fams.entry(k.clone()).or_insert_with(|| v.clone());
        }
        if force || fams.len() > before {
            root_obj.insert("process_families".to_owned(), serde_json::to_value(fams)?);
            changed = true;
        }
    }

    if rep.context_config_dir.is_some()
        || rep.mcp_registry_dir.is_some()
        || !rep.discovered_monitored_plugins.is_empty()
        || rep.rtk_detected
    {
        let mut cg: ContextGovCfg = root_obj
            .get("context_governance")
            .and_then(|v| maint_core::config::parse_json_value(v).ok())
            .unwrap_or_else(|| current_pol.context_governance.clone());
        let mut cg_changed = false;
        if cg.enabled.is_none() {
            cg.enabled = Some(true);
            cg_changed = true;
        }
        if cg.config_dir.trim().is_empty() {
            if let Some(ref d) = rep.context_config_dir {
                cg.config_dir = d.clone();
                cg_changed = true;
            }
        }
        if cg.mcp_registry_dir.trim().is_empty() {
            if let Some(ref d) = rep.mcp_registry_dir {
                cg.mcp_registry_dir = d.clone();
                cg_changed = true;
            }
        }
        if cg.expected_mcp_servers.is_empty() && !rep.expected_mcp_servers.is_empty() {
            cg.expected_mcp_servers = rep.expected_mcp_servers.clone();
            cg_changed = true;
        }
        if (force || cg.monitored_plugins.is_empty())
            && !rep.discovered_monitored_plugins.is_empty()
        {
            cg.monitored_plugins = rep.discovered_monitored_plugins.clone();
            cg_changed = true;
        }
        if rep.rtk_detected && !cg.rtk_audit_enabled {
            cg.rtk_audit_enabled = true;
            if cg.rtk_config_dir.trim().is_empty() {
                if let Some(ref d) = rep.rtk_config_dir {
                    cg.rtk_config_dir = d.clone();
                }
            }
            cg_changed = true;
        }
        if cg_changed {
            root_obj.insert("context_governance".to_owned(), serde_json::to_value(cg)?);
            changed = true;
        }
    }

    if rep.memory_bridge_script.is_some() || rep.dev_memory_projects_dir.is_some() {
        let mut mb: MemoryBridgeCfg = root_obj
            .get("memory_bridge")
            .and_then(|v| maint_core::config::parse_json_value(v).ok())
            .unwrap_or_else(|| current_pol.memory_bridge.clone());
        let mut mb_changed = false;
        if let Some(ref script) = rep.memory_bridge_script {
            if force || mb.script_path.trim().is_empty() || mb.enabled.is_none() {
                mb.enabled = Some(true);
                mb.script_path = script.clone();
                mb_changed = true;
            }
        }
        if let Some(ref pdir) = rep.dev_memory_projects_dir {
            if force || mb.projects_dir.trim().is_empty() {
                mb.projects_dir = pdir.clone();
                mb_changed = true;
            }
        }
        if mb_changed {
            if mb.kind.trim().is_empty() {
                mb.kind = "dev-memory".to_owned();
            }
            root_obj.insert("memory_bridge".to_owned(), serde_json::to_value(mb)?);
            changed = true;
        }
    }

    if let Some(ref cdb) = rep.inference_cache_db {
        let mut ig: InferenceGovCfg = root_obj
            .get("inference_governance")
            .and_then(|v| maint_core::config::parse_json_value(v).ok())
            .unwrap_or_else(|| current_pol.inference_governance.clone());
        if force || ig.cache_db_path.trim().is_empty() {
            ig.cache_db_path = cdb.clone();
            root_obj.insert("inference_governance".to_owned(), serde_json::to_value(ig)?);
            changed = true;
        }
    }

    if !rep.wsl_ignored_daemon_args.is_empty() {
        let mut wg: WslGovCfg = root_obj
            .get("wsl_governor")
            .and_then(|v| maint_core::config::parse_json_value(v).ok())
            .unwrap_or_else(|| current_pol.wsl_governor.clone());
        let before_len = wg.ignored_daemon_args_patterns.len();
        let mut seen: BTreeSet<String> = wg
            .ignored_daemon_args_patterns
            .iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .collect();
        for pat in &rep.wsl_ignored_daemon_args {
            if seen.insert(pat.to_ascii_lowercase()) {
                wg.ignored_daemon_args_patterns.push(pat.clone());
            }
        }
        if force || wg.ignored_daemon_args_patterns.len() > before_len {
            root_obj.insert("wsl_governor".to_owned(), serde_json::to_value(wg)?);
            changed = true;
        }
    }

    if changed {
        write_atomic_utf8(
            &local_p,
            &format!("{}\n", maint_core::to_pretty_json(&overlay)?),
        )?;
    }
    Ok(changed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_go_env_text_fills_missing_go_cache_without_overwriting_env() {
        let mut map = BTreeMap::new();
        map.insert("go_cache".to_owned(), r"D:\env-go-cache".to_owned());
        parse_go_env_text(
            "# comment\nGOCACHE=R:\\ignored\nGOMODCACHE=\"R:\\go-mod\"\nOTHER=1\n",
            &mut map,
        );
        assert_eq!(
            map.get("go_cache").map(String::as_str),
            Some(r"D:\env-go-cache")
        );
        assert_eq!(
            map.get("go_mod_cache").map(String::as_str),
            Some(r"R:\go-mod")
        );
    }
}
