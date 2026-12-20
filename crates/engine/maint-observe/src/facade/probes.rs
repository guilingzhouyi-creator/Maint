#[cfg(windows)]
use maint_core::HomePaths;
#[cfg(windows)]
use maint_core::config::catalog;
use maint_core::{OutPaths, Result};
use serde::Serialize;
use serde_json::Value;
use std::path::Path;

#[cfg(windows)]
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct TzStatusReply<R, P> {
    ok: bool,
    active_proxy_runtime: R,
    toolchain_tz_probe: P,
    baseline_active: bool,
}

#[cfg(not(windows))]
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PortableUnsupportedReply {
    ok: bool,
    supported: bool,
    platform: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    utc_bias_minutes: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    observed_listeners: Option<usize>,
    reason: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PortableHostHardwareReply<V, L, C> {
    ok: bool,
    platform: &'static str,
    family: &'static str,
    is_native: bool,
    main_dir: String,
    out_dir: String,
    elevated: bool,
    uptime_secs: Option<u64>,
    memory: Option<Value>,
    hardware: Option<Value>,
    volumes: V,
    tcp_listeners_count: usize,
    tcp_listeners: L,
    capabilities: C,
}

/// Sample live OS memory cache & standby counters via shared analytics kernel probe.
pub fn sample_live_memory_file_cache_value(main_dir: &Path, reason: &str) -> Result<Value> {
    crate::memory_file_cache::sample_live_memory_file_cache_value(main_dir, reason)
}

/// Inspect toolchain & OS timezone baseline, exit proxy route, and WSL sync state.
#[must_use]
pub fn probe_tz_status(setup_dir: &Path, main_dir: &Path, out_dir: &Path, deep: bool) -> Value {
    #[cfg(windows)]
    {
        let plane_opt = maint_core::config_plane::global_config_plane_pool()
            .snapshot_for(main_dir)
            .ok();
        let default_net = maint_core::config::NetworkConfig::default();
        let net_cfg = plane_opt
            .as_ref()
            .map_or(&default_net, |s| s.network.as_ref());
        let catalog_ov = plane_opt
            .as_ref()
            .map(|s| std::sync::Arc::clone(&s.catalog_overrides));
        let baseline_p = out_dir.join(catalog::REL_ENV_TZ_BASELINE);
        let baseline = maint_win32::read_env_tz_baseline(&baseline_p);
        let expected_exit_iana = baseline
            .as_ref()
            .filter(|b| b.override_active)
            .and_then(|b| b.managed_exit_iana.as_deref());
        let wsl_file = setup_dir
            .join(catalog::DIR_ARCHIVE)
            .join(catalog::FILE_CURRENT_TZ_IANA);
        let ports_cfg_opt = net_cfg.is_ports_configured().then_some(&net_cfg.ports);
        let runtime = maint_win32::discover_active_proxy_runtime_with_overrides(
            &net_cfg.profile,
            ports_cfg_opt,
            catalog_ov.as_deref().and_then(|c| c.proxy_stacks.as_ref()),
        );
        let probe = maint_win32::tz_lookup::probe_toolchain_timezone_with_specs(
            expected_exit_iana,
            Some(&baseline_p),
            Some(&wsl_file),
            deep,
            catalog_ov.as_deref().map_or(&[], |c| &c.toolchain_probes),
        );
        let conflict = probe.conflict_detected;
        maint_core::to_json_value(TzStatusReply {
            ok: !conflict,
            active_proxy_runtime: runtime,
            toolchain_tz_probe: probe,
            baseline_active: baseline.as_ref().is_some_and(|b| b.override_active),
        })
        .unwrap_or(Value::Null)
    }
    #[cfg(not(windows))]
    {
        let _ = (setup_dir, main_dir, out_dir, deep);
        let bias = match maint_core::platform_ports()
            .network_probe
            .current_tz_utc_bias_minutes()
        {
            maint_core::PortOutcome::Ok(mins) => Some(mins),
            _ => None,
        };
        maint_core::to_json_value(PortableUnsupportedReply {
            ok: true,
            supported: false,
            platform: maint_core::platform_ports().identity.id,
            utc_bias_minutes: bias,
            observed_listeners: None,
            reason: "toolchain timezone & proxy runtime probe requires native platform adapter",
        })
        .unwrap_or(Value::Null)
    }
}

/// Verify listening ports against configured `network.ports` contracts.
pub fn probe_net_verify(setup_dir: &Path, main_dir: &Path) -> Result<Value> {
    #[cfg(windows)]
    {
        let plane_opt = maint_core::config_plane::global_config_plane_pool()
            .snapshot_for(main_dir)
            .ok();
        let default_net = maint_core::config::NetworkConfig::default();
        let net_cfg = plane_opt
            .as_ref()
            .map_or(&default_net, |s| s.network.as_ref());
        let tcp_rows = maint_win32::network_win::query_tcp_listener_rows();
        let rep = maint_win32::verify_ports_contract_for_cfg_with_tcp(
            setup_dir,
            &net_cfg.ports,
            &tcp_rows,
        )?;
        Ok(maint_core::to_json_value(rep)?)
    }
    #[cfg(not(windows))]
    {
        let _ = (setup_dir, main_dir);
        let listeners = match maint_core::platform_ports()
            .network_probe
            .query_tcp_listeners()
        {
            maint_core::PortOutcome::Ok(rows) => rows,
            _ => Vec::new(),
        };
        Ok(maint_core::to_json_value(PortableUnsupportedReply {
            ok: true,
            supported: false,
            platform: maint_core::platform_ports().identity.id,
            utc_bias_minutes: None,
            observed_listeners: Some(listeners.len()),
            reason: "ports contract verification requires native network adapter",
        })?)
    }
}

/// Check live DoH resolver health and baseline state.
pub fn probe_doh_status(setup_dir: &Path, main_dir: &Path) -> Result<Value> {
    #[cfg(windows)]
    {
        let arch = setup_dir.join(catalog::DIR_ARCHIVE);
        let plane_opt = maint_core::config_plane::global_config_plane_pool()
            .snapshot_for(main_dir)
            .ok();
        let default_net = maint_core::config::NetworkConfig::default();
        let net_cfg = plane_opt
            .as_ref()
            .map_or(&default_net, |s| s.network.as_ref());
        let net_p = HomePaths::new(main_dir).network();
        let paths = maint_win32::DohPaths::with_files(setup_dir, &arch, &net_p, &net_p);
        let rep = maint_win32::ensure_doh_tick_for_network(&paths, net_cfg, true, false)?;
        Ok(maint_core::to_json_value(rep)?)
    }
    #[cfg(not(windows))]
    {
        let _ = (setup_dir, main_dir);
        Ok(maint_core::to_json_value(PortableUnsupportedReply {
            ok: true,
            supported: false,
            platform: maint_core::platform_ports().identity.id,
            utc_bias_minutes: None,
            observed_listeners: None,
            reason: "OS DoH resolver guard requires native platform adapter",
        })?)
    }
}

/// Read bounded JSON report cache when SQLite is excluded (`maintd-user.exe`).
#[must_use]
pub fn read_cached_token_analytics(out_dir: &Path) -> Option<Value> {
    let p = OutPaths::new(out_dir).token_analytics_latest();
    maint_core::sync::read_json_no_bom::<Value>(&p).ok()
}

/// Collect OS-neutral host hardware, memory, volume capacity, uptime, and listener telemetry
/// through active [`maint_core::PlatformPorts`] (works uniformly on Windows, Linux, and custom Rust OSes).
#[must_use]
pub fn build_portable_host_hardware_payload(main_dir: &Path, out_dir: &Path) -> Value {
    let ports = maint_core::platform_ports();
    let memory = match ports.host_telemetry.query_os_memory_quick() {
        maint_core::PortOutcome::Ok(m) => maint_core::to_json_value(m).ok(),
        _ => None,
    };
    let hardware = match ports.host_telemetry.query_host_hardware_quick() {
        maint_core::PortOutcome::Ok(hw) => maint_core::to_json_value(hw).ok(),
        _ => None,
    };
    let uptime_secs = match ports.host_telemetry.query_uptime_secs() {
        maint_core::PortOutcome::Ok(s) => Some(s),
        _ => None,
    };
    let volumes = match ports.fs_volume.query_fixed_volumes() {
        maint_core::PortOutcome::Ok(v) => v,
        _ => Vec::new(),
    };
    let tcp_listeners = match ports.network_probe.query_tcp_listeners() {
        maint_core::PortOutcome::Ok(rows) => rows,
        _ => Vec::new(),
    };
    let tcp_listeners_count = tcp_listeners.len();
    maint_core::to_json_value(PortableHostHardwareReply {
        ok: true,
        platform: ports.identity.id,
        family: ports.identity.family,
        is_native: ports.identity.is_native,
        main_dir: main_dir.display().to_string(),
        out_dir: out_dir.display().to_string(),
        elevated: ports.privilege.is_elevated(),
        uptime_secs,
        memory,
        hardware,
        volumes,
        tcp_listeners_count,
        tcp_listeners,
        capabilities: ports.capability_summary(),
    })
    .unwrap_or(Value::Null)
}
