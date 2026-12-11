use maint_core::config::catalog;
use maint_core::{HomePaths, OutPaths, Result};
use serde_json::{json, Value};
use std::path::Path;

/// Sample live OS memory cache & standby counters via shared analytics kernel probe.
pub fn sample_live_memcache_value(main_dir: &Path, reason: &str) -> Result<Value> {
    crate::memcache::sample_live_memcache_value(main_dir, reason)
}

/// Inspect toolchain & OS timezone baseline, exit proxy route, and WSL sync state.
#[must_use]
pub fn probe_tz_status(setup_dir: &Path, main_dir: &Path, out_dir: &Path, deep: bool) -> Value {
    let plane_opt = maint_core::config_plane::global_config_plane_pool()
        .snapshot_for(main_dir)
        .ok();
    let net_cfg = plane_opt
        .as_ref()
        .map(|s| (*s.network).clone())
        .unwrap_or_default();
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
    let ports_cfg_opt = net_cfg
        .is_ports_configured()
        .then_some(net_cfg.ports.clone());
    let runtime = maint_win32::discover_active_proxy_runtime_with_overrides(
        &net_cfg.profile,
        ports_cfg_opt.as_ref(),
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
    json!({
        "ok": !conflict,
        "activeProxyRuntime": runtime,
        "toolchainTzProbe": probe,
        "baselineActive": baseline.as_ref().is_some_and(|b| b.override_active),
    })
}

/// Verify listening ports against configured `network.ports` contracts.
pub fn probe_net_verify(setup_dir: &Path, main_dir: &Path) -> Result<Value> {
    let net_cfg = maint_core::config_plane::global_config_plane_pool()
        .snapshot_for(main_dir)
        .map(|s| (*s.network).clone())
        .unwrap_or_default();
    let tcp_rows = maint_win32::network_win::query_tcp_listener_rows();
    let rep =
        maint_win32::verify_ports_contract_for_cfg_with_tcp(setup_dir, &net_cfg.ports, &tcp_rows)?;
    Ok(serde_json::to_value(rep)?)
}

/// Check live DoH resolver health and baseline state.
pub fn probe_doh_status(setup_dir: &Path, main_dir: &Path) -> Result<Value> {
    let arch = setup_dir.join(catalog::DIR_ARCHIVE);
    let net_cfg = maint_core::config_plane::global_config_plane_pool()
        .snapshot_for(main_dir)
        .map(|s| (*s.network).clone())
        .unwrap_or_default();
    let net_p = HomePaths::new(main_dir).network();
    let paths = maint_win32::DohPaths::with_files(setup_dir, &arch, &net_p, &net_p);
    let rep = maint_win32::ensure_doh_tick_for_network(&paths, &net_cfg, true, false)?;
    Ok(serde_json::to_value(rep)?)
}

/// Read bounded JSON report cache when SQLite is excluded (`maintd-user.exe`).
#[must_use]
pub fn read_cached_token_analytics(out_dir: &Path) -> Option<Value> {
    let p = OutPaths::new(out_dir).token_analytics_latest();
    maint_core::sync::read_json_no_bom::<Value>(&p).ok()
}
