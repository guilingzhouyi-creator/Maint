use maint_core::capabilities::{
    build_capability_registry, parse_wslconfig_settings, CapabilityRegistry, DiscoveredAgentStore,
    DiscoveredVolume, GpuCapability, NetworkManagementDisclosure, ProbeSnapshot, ProxyCapability,
    WindowsOptimizationCapability,
};
use maint_core::config::{
    expand_env_vars, AgentAdapterSpec, ContextGovCfg, InferenceGovCfg, MemoryBridgeCfg,
    MonitoredPluginSpec, Policy,
};
use maint_core::discovery::{resolve_maint_home, resolve_out_dir_from_home};
use maint_core::sync::{read_json_no_bom, write_atomic_utf8};
use maint_win32::filesystem_ntfs::query_fixed_volumes;
use maint_win32::memory_pdh::snapshot_processes;
use maint_win32::network_win::query_tcp_table;
use maint_win32::nvml::query_nvidia_nvml;
use maint_win32::os_env::{decode_win_cli_bytes, run_hidden_capture};
use maint_win32::sys_info::{find_path_executables, query_defender_telemetry};
use maint_win32::wmi_storage::query_video_controllers;
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Probe dynamic toolchain cache environment overrides without spawning subprocesses.
#[must_use]
pub fn probe_tool_cache_paths() -> BTreeMap<String, String> {
    let mut tool_cache_paths: BTreeMap<String, String> = BTreeMap::new();
    for (cache_key, env_name) in [
        ("npm_cache", "npm_config_cache"),
        ("uv_cache", "UV_CACHE_DIR"),
        ("go_cache", "GOCACHE"),
        ("go_mod_cache", "GOMODCACHE"),
        ("playwright_browsers", "PLAYWRIGHT_BROWSERS_PATH"),
        ("cargo_target_dir", "CARGO_TARGET_DIR"),
        ("cargo_home", "CARGO_HOME"),
        ("rustup_home", "RUSTUP_HOME"),
        ("pip_cache_dir", "PIP_CACHE_DIR"),
    ] {
        if let Ok(val) = std::env::var(env_name) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                tool_cache_paths.insert(cache_key.to_owned(), trimmed.to_owned());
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
    let Ok(out) = run_hidden_capture("wsl.exe", &["--list", "--quiet"], None) else {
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
        || {
            std::env::var("SystemDrive")
                .unwrap_or_else(|_| "C:".to_owned())
                .trim_end_matches(['\\', '/'])
                .to_owned()
        },
        Policy::resolved_system_drive,
    );

    let volumes: Vec<DiscoveredVolume> = query_fixed_volumes()
        .into_iter()
        .map(|v| {
            let is_sys = v.drive.eq_ignore_ascii_case(&sys_drv);
            let fs_low = v.fs.to_ascii_lowercase();
            DiscoveredVolume {
                is_dev_drive: fs_low == "refs",
                is_system: is_sys,
                drive: v.drive,
                filesystem: v.fs,
                size_gb: v.size_gb,
                free_gb: v.free_gb,
            }
        })
        .collect();

    let nv = query_nvidia_nvml();
    let adapters = query_video_controllers();
    let gpu = GpuCapability {
        present: nv.is_some() || !adapters.is_empty(),
        adapter_names: adapters.into_iter().map(|a| a.name).collect(),
        nvml_available: nv.is_some(),
    };

    let procs = snapshot_processes(false);
    let setup_dir_opt = policy
        .as_ref()
        .filter(|p| {
            !p.network_ssot_path.trim().is_empty()
                || !p.network_profile.proxy_root.trim().is_empty()
        })
        .map(|p| p.resolved_proxy_setup_dir_in(&res.main_dir))
        .or_else(|| {
            let candidate = res.main_dir.join("config").join("ports.json");
            candidate.is_file().then(|| res.main_dir.join("config"))
        });
    let ports_present = setup_dir_opt
        .as_ref()
        .is_some_and(|d| d.join("ports.json").is_file());
    let bridge_present = policy.as_ref().is_some_and(|pol| {
        let sdir = pol.resolved_proxy_setup_dir();
        let root_d = sdir.parent().unwrap_or(&sdir);
        pol.network_profile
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
    let clash_detected = policy.as_ref().is_some_and(|pol| {
        !pol.network_profile.upstream_process_names.is_empty()
            && procs.iter().any(|p| {
                pol.network_profile
                    .upstream_process_names
                    .iter()
                    .any(|u| p.name_lower.contains(&u.trim().to_ascii_lowercase()))
            })
    });
    let proxy_enabled = policy.as_ref().is_some_and(|p| p.network_profile.enabled);
    let proxy_stack = ProxyCapability {
        configured: proxy_enabled && ports_present,
        ports_json_present: ports_present,
        bridge_exe_present: bridge_present,
        clash_detected,
    };

    let (tcp_rows, _) = query_tcp_table();
    let proc_by_pid: std::collections::HashMap<u32, &str> =
        procs.iter().map(|p| (p.pid, p.name.as_str())).collect();
    let mut seen_listen: std::collections::BTreeSet<(u16, String)> =
        std::collections::BTreeSet::new();
    let mut discovered_listeners: Vec<(u16, String, String)> = Vec::new();
    let mut listening_ports_sample: Vec<String> = Vec::new();
    for r in tcp_rows
        .into_iter()
        .filter(|r| r.state == 2 && r.local_port > 0)
    {
        let pname = proc_by_pid
            .get(&r.pid)
            .copied()
            .unwrap_or("system")
            .to_owned();
        if !seen_listen.insert((r.local_port, pname.clone())) {
            continue;
        }
        let exposure = if r.local_addr == "127.0.0.1" || r.local_addr == "::1" {
            "LoopbackOnly".to_owned()
        } else {
            "LocalOrLan".to_owned()
        };
        if listening_ports_sample.len() < 16 {
            listening_ports_sample.push(format!("{}:{}({})", r.local_addr, r.local_port, pname));
        }
        discovered_listeners.push((r.local_port, pname, exposure));
    }
    let currently_managed = proxy_enabled;
    let disclosure_needed = !currently_managed
        && policy
            .as_ref()
            .is_none_or(|p| p.network_profile.managed_by_user.is_none());
    let active_preset = policy.as_ref().map_or_else(
        || "neutral".to_owned(),
        |p| {
            let pr = p.network_profile.preset.trim();
            if pr.is_empty() {
                "neutral".to_owned()
            } else {
                pr.to_owned()
            }
        },
    );
    let listener_cnt = seen_listen.len();
    let network_disclosure = NetworkManagementDisclosure {
        disclosure_needed,
        currently_managed,
        ports_config_present: ports_present,
        active_preset,
        detected_listeners_count: listener_cnt,
        listening_ports_sample,
        available_presets: vec![
            "neutral".to_owned(),
            "local_ports".to_owned(),
            "proxypair_doh".to_owned(),
        ],
        prompt_summary: format!(
            "First-install notice / 首次安装公示: detected {listener_cnt} active listening port(s). Default remains neutral; choose whether Maint should normalize and manage local network ports & stack policies via `maint init --network-mode managed|skip|preset` (--network-preset local_ports|proxypair_doh) or MCP `maint_net_config`."
        ),
        discovered_listeners,
    };

    let home_dir = PathBuf::from(std::env::var("USERPROFILE").unwrap_or_default());
    let localapp = PathBuf::from(std::env::var("LOCALAPPDATA").unwrap_or_default());
    let store_candidates = [
        ("antigravity", home_dir.join(r".gemini\antigravity")),
        ("antigravity-ide", home_dir.join(r".gemini\antigravity-ide")),
        ("codex", home_dir.join(".codex")),
        ("codex-vscode", home_dir.join(".codex-vscode")),
        ("opencode", home_dir.join(r".local\share\opencode")),
        ("zcode", home_dir.join(".zcode")),
        ("workbuddy", home_dir.join(".workbuddy")),
        ("dsh", home_dir.join(".dsh")),
        ("claude", home_dir.join(".claude")),
        ("gemini-cli", localapp.join("gemini-cli")),
        ("cursor", home_dir.join(".cursor")),
        ("windsurf", home_dir.join(".windsurf")),
        ("vscode", home_dir.join(".vscode")),
    ];
    let mut agent_stores: Vec<DiscoveredAgentStore> = store_candidates
        .into_iter()
        .map(|(id, p)| DiscoveredAgentStore {
            id: id.to_owned(),
            present: p.is_dir(),
            path: p.display().to_string(),
        })
        .collect();
    if let Some(pol) = policy.as_ref() {
        for ad in &pol.agent_adapters {
            if !ad.enabled || ad.id.trim().is_empty() {
                continue;
            }
            if agent_stores
                .iter()
                .any(|s| s.id.eq_ignore_ascii_case(ad.id.trim()))
            {
                continue;
            }
            if let Some(first_raw) = ad.store_paths.first() {
                let expanded = PathBuf::from(maint_core::config::expand_env_vars(first_raw));
                let present = ad
                    .store_paths
                    .iter()
                    .any(|raw| PathBuf::from(maint_core::config::expand_env_vars(raw)).is_dir());
                agent_stores.push(DiscoveredAgentStore {
                    id: ad.id.trim().to_owned(),
                    present,
                    path: expanded.display().to_string(),
                });
            }
        }
    }

    let memory_bridge_available = policy
        .as_ref()
        .is_some_and(|p| p.resolved_memory_bridge_script(&res.main_dir).is_some());

    const TOOLCHAIN_PROBES: &[&str] = &[
        "cargo", "rustc", "rustup", "sccache", "node", "pnpm", "uv", "python", "go", "git", "wsl",
        "docker", "gradle",
    ];
    let found_bins = find_path_executables(TOOLCHAIN_PROBES);
    let mut toolchains: Vec<String> = TOOLCHAIN_PROBES
        .iter()
        .filter(|&&tool| found_bins.get(tool).is_some_and(|paths| !paths.is_empty()))
        .map(|&tool| tool.to_owned())
        .collect();
    toolchains.sort();

    let defender = query_defender_telemetry();
    let mem_comp_running = procs
        .iter()
        .any(|p| p.name_lower.starts_with("memory compression"));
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
    };

    build_capability_registry(ProbeSnapshot {
        maint_home: res.main_dir,
        home_source: res.source.to_owned(),
        out_dir,
        system_drive: sys_drv,
        volumes,
        wsl_distros: discover_wsl_distros(),
        gpu,
        proxy_stack,
        agent_stores,
        memory_bridge_available,
        toolchains,
        windows_optimization,
        tool_cache_paths: probe_tool_cache_paths(),
        network_disclosure,
    })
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
    pub notes: Vec<String>,
}

fn known_discoverable_adapters() -> Vec<AgentAdapterSpec> {
    vec![
        AgentAdapterSpec {
            id: "antigravity".to_owned(),
            kind: "antigravity".to_owned(),
            label: "Antigravity".to_owned(),
            store_paths: vec!["~/.gemini/antigravity".to_owned()],
            bin_paths: vec!["~/.gemini/bin".to_owned()],
            extra_cache_dirs: vec![r"%APPDATA%\Antigravity".to_owned()],
            worktree_dirs: vec!["~/.gemini/antigravity/worktrees".to_owned()],
            vendor_safelist_names: vec!["antigravity".to_owned()],
            lzx_compress_enabled: true,
            enabled: true,
            ..Default::default()
        },
        AgentAdapterSpec {
            id: "antigravity-ide".to_owned(),
            kind: "antigravity".to_owned(),
            label: "Antigravity IDE".to_owned(),
            store_paths: vec!["~/.gemini/antigravity-ide".to_owned()],
            vendor_safelist_names: vec!["antigravity".to_owned()],
            lzx_compress_enabled: true,
            enabled: true,
            ..Default::default()
        },
        AgentAdapterSpec {
            id: "antigravity-cli".to_owned(),
            kind: "antigravity".to_owned(),
            label: "Antigravity CLI".to_owned(),
            store_paths: vec!["~/.gemini/antigravity-cli".to_owned()],
            vendor_safelist_names: vec!["antigravity".to_owned()],
            lzx_compress_enabled: true,
            enabled: true,
            ..Default::default()
        },
        AgentAdapterSpec {
            id: "codex".to_owned(),
            kind: "codex".to_owned(),
            label: "Codex".to_owned(),
            store_paths: vec!["~/.codex".to_owned()],
            auth_rel_paths: vec!["auth.json".to_owned()],
            enabled: true,
            ..Default::default()
        },
        AgentAdapterSpec {
            id: "codex-vscode".to_owned(),
            kind: "codex".to_owned(),
            label: "Codex VS Code".to_owned(),
            store_paths: vec!["~/.codex-vscode".to_owned()],
            enabled: true,
            ..Default::default()
        },
        AgentAdapterSpec {
            id: "opencode".to_owned(),
            kind: "sqlite".to_owned(),
            label: "OpenCode".to_owned(),
            store_paths: vec!["~/.local/share/opencode".to_owned()],
            db_rel: "opencode.db".to_owned(),
            db_warn_mb: 256.0,
            auth_rel_paths: vec!["auth.json".to_owned()],
            lzx_compress_enabled: true,
            enabled: true,
            ..Default::default()
        },
        AgentAdapterSpec {
            id: "zcode".to_owned(),
            kind: "sqlite".to_owned(),
            label: "ZCode".to_owned(),
            store_paths: vec!["~/.zcode".to_owned()],
            db_rel: "cli/db/db.sqlite|v2/db/db.sqlite".to_owned(),
            extra_cache_dirs: vec![r"%APPDATA%\ZCode".to_owned()],
            rollout_rel: "cli/rollout".to_owned(),
            enabled: true,
            ..Default::default()
        },
        AgentAdapterSpec {
            id: "workbuddy".to_owned(),
            kind: "workbuddy".to_owned(),
            label: "WorkBuddy".to_owned(),
            store_paths: vec!["~/.workbuddy".to_owned()],
            log_dirs: vec!["~/.workbuddy/logs".to_owned()],
            log_prune_days: 14,
            lzx_compress_enabled: true,
            enabled: true,
            ..Default::default()
        },
        AgentAdapterSpec {
            id: "dsh".to_owned(),
            kind: "workbuddy".to_owned(),
            label: "DSH".to_owned(),
            store_paths: vec!["~/.dsh".to_owned()],
            enabled: true,
            ..Default::default()
        },
        AgentAdapterSpec {
            id: "pi".to_owned(),
            kind: "light".to_owned(),
            label: "Pi".to_owned(),
            store_paths: vec!["~/.pi".to_owned()],
            enabled: true,
            ..Default::default()
        },
        AgentAdapterSpec {
            id: "copilot-cli".to_owned(),
            kind: "light".to_owned(),
            label: "GitHub Copilot CLI".to_owned(),
            store_paths: vec!["~/.copilot".to_owned()],
            enabled: true,
            ..Default::default()
        },
        AgentAdapterSpec {
            id: "claude".to_owned(),
            kind: "light".to_owned(),
            label: "Claude Code".to_owned(),
            store_paths: vec!["~/.claude".to_owned()],
            auth_rel_paths: vec!["settings.json".to_owned()],
            enabled: true,
            ..Default::default()
        },
        AgentAdapterSpec {
            id: "cc-switch".to_owned(),
            kind: "light".to_owned(),
            label: "CC Switch".to_owned(),
            store_paths: vec!["~/.cc-switch".to_owned()],
            enabled: true,
            ..Default::default()
        },
        AgentAdapterSpec {
            id: "magpie".to_owned(),
            kind: "light".to_owned(),
            label: "Magpie".to_owned(),
            store_paths: vec!["~/.config/magpie".to_owned()],
            extra_cache_dirs: vec!["~/.cache/magpie".to_owned()],
            archive_dirs: vec!["~/.config/magpie/request-archive".to_owned()],
            archive_compact_days: 3,
            archive_prune_days: 30,
            auth_rel_paths: vec!["logins.json".to_owned()],
            vendor_safelist_names: vec!["magpie".to_owned()],
            lzx_compress_enabled: true,
            enabled: true,
            ..Default::default()
        },
        AgentAdapterSpec {
            id: "cursor".to_owned(),
            kind: "light".to_owned(),
            label: "Cursor".to_owned(),
            store_paths: vec!["~/.cursor".to_owned()],
            extra_cache_dirs: vec![r"%APPDATA%\Cursor".to_owned()],
            enabled: true,
            ..Default::default()
        },
        AgentAdapterSpec {
            id: "windsurf".to_owned(),
            kind: "light".to_owned(),
            label: "Windsurf".to_owned(),
            store_paths: vec!["~/.windsurf".to_owned()],
            extra_cache_dirs: vec![r"%APPDATA%\Windsurf".to_owned()],
            enabled: true,
            ..Default::default()
        },
    ]
}

fn expand_home_rel_probe(raw: &str, home: &Path) -> PathBuf {
    let expanded = expand_env_vars(raw.trim());
    if let Some(rest) = expanded
        .strip_prefix("~/")
        .or_else(|| expanded.strip_prefix(r"~\"))
    {
        return rest
            .split(['/', '\\'])
            .filter(|s| !s.is_empty())
            .fold(home.to_path_buf(), |acc, seg| acc.join(seg));
    }
    PathBuf::from(expanded)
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

    for ad in known_discoverable_adapters() {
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
        let af_dir = gemini_cfg.join(r"plugins\agy-fast");
        if af_dir.is_dir() {
            rep.discovered_monitored_plugins.push(MonitoredPluginSpec {
                id: "agy-fast".to_owned(),
                kind: "mcp_plugin".to_owned(),
                dir: r"%USERPROFILE%\.gemini\config\plugins\agy-fast".to_owned(),
                mcp_config_rel: "mcp_config.json".to_owned(),
                server_key: "fast".to_owned(),
                rules_rel: r"rules\AGENTS.md".to_owned(),
                max_rule_bytes: 6500,
                forbidden_eager_tools: Vec::new(),
                enabled: true,
            });
            rep.expected_mcp_servers.push("agy-fast_fast".to_owned());
        }
        let dm_dir = gemini_cfg.join(r"plugins\dev-memory");
        if dm_dir.is_dir() {
            rep.discovered_monitored_plugins.push(MonitoredPluginSpec {
                id: "dev-memory".to_owned(),
                kind: "mcp_plugin".to_owned(),
                dir: r"%USERPROFILE%\.gemini\config\plugins\dev-memory".to_owned(),
                mcp_config_rel: "mcp_config.json".to_owned(),
                server_key: "devmem".to_owned(),
                rules_rel: r"rules\AGENTS.md".to_owned(),
                max_rule_bytes: 1600,
                forbidden_eager_tools: vec![
                    "devmem_supersede".to_owned(),
                    "devmem_stats".to_owned(),
                ],
                enabled: true,
            });
            rep.expected_mcp_servers
                .push("dev-memory_devmem".to_owned());
        }
    }
    let magpie_cfg = home.join(r".config\magpie");
    if magpie_cfg.is_dir() {
        rep.mcp_registry_dir = Some(r"%USERPROFILE%\.config\magpie".to_owned());
        rep.expected_mcp_servers.push("magpie".to_owned());
    }
    rep.expected_mcp_servers.push("pc-maintenance".to_owned());

    let rtk_roam = roamapp.join("rtk");
    let rtk_local = localapp.join("rtk");
    if rtk_roam.join("config.toml").is_file() || rtk_local.join("history.db").is_file() {
        rep.rtk_detected = true;
        rep.rtk_config_dir = Some(r"%APPDATA%\rtk".to_owned());
    }

    for rel in [r"lib\memory_bridge.py", r"lib\devmem_bridge.py"] {
        if main_dir.join(rel).is_file() {
            rep.memory_bridge_script = Some(rel.to_owned());
            break;
        }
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
    rep.notes.push(format!(
        "discovered {} agent adapter(s), {} monitored plugin(s), rtk={}, memory_bridge={}",
        rep.discovered_adapters.len(),
        rep.discovered_monitored_plugins.len(),
        rep.rtk_detected,
        rep.memory_bridge_script.is_some()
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
    let current_pol = Policy::load_from_main_dir(main_dir).unwrap_or_default();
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
            .and_then(|v| serde_json::from_value(v.clone()).ok())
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

    if let Some(ref script) = rep.memory_bridge_script {
        let mut mb: MemoryBridgeCfg = root_obj
            .get("memory_bridge")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_else(|| current_pol.memory_bridge.clone());
        if force || mb.script_path.trim().is_empty() || mb.enabled.is_none() {
            mb.enabled = Some(true);
            mb.script_path = script.clone();
            root_obj.insert("memory_bridge".to_owned(), serde_json::to_value(mb)?);
            changed = true;
        }
    }

    if let Some(ref pdir) = rep.dev_memory_projects_dir {
        let mut dms = current_pol.dev_memory_sync.clone();
        if force || dms.projects_dir.trim().is_empty() {
            dms.projects_dir = pdir.clone();
            root_obj.insert("dev_memory_sync".to_owned(), serde_json::to_value(dms)?);
            changed = true;
        }
    }

    if let Some(ref cdb) = rep.inference_cache_db {
        let mut ig: InferenceGovCfg = root_obj
            .get("inference_governance")
            .and_then(|v| serde_json::from_value(v.clone()).ok())
            .unwrap_or_else(|| current_pol.inference_governance.clone());
        if force || ig.cache_db_path.trim().is_empty() {
            ig.cache_db_path = cdb.clone();
            root_obj.insert("inference_governance".to_owned(), serde_json::to_value(ig)?);
            changed = true;
        }
    }

    if changed {
        write_atomic_utf8(
            &local_p,
            &format!("{}\n", serde_json::to_string_pretty(&overlay)?),
        )?;
    }
    Ok(changed)
}
