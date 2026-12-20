//! Host runtime bootstrap and platform/session orchestration services owned by `maint-ops`
//! so transport frontends (`maint-cli`) never import `maint-win32` or `maint-sessions` directly.

mod doh;
mod doh_types;

pub use doh::{
    DohServiceAction, DohServiceResult, cleanup_disabled_network_artifacts, run_doh_service_action,
    run_harden_service,
};

use crate::governance_gate::{OpsMutationGateReq, authorize_ops_mutation_req};
use maint_core::config::Policy;
use maint_core::error::{MaintError, Result};
use maint_core::{AccessTier, ExecutionContext, ExposurePolicy};
use maint_sessions::usage_ledger::{
    IngestStats, build_token_analytics, ingest_usage_csv_with_ctx, open_ledger,
    pull_usage_incremental_with_args, usage_ledger_db_path,
};
#[cfg(windows)]
use maint_win32::sys_info::find_path_executables;
use serde_json::Value;
#[cfg(not(windows))]
use serde_json::json;
use std::fs;
use std::path::{Path, PathBuf};

#[cfg(not(windows))]
fn find_path_executables(candidates: &[&str]) -> std::collections::BTreeMap<String, Vec<String>> {
    let mut out = std::collections::BTreeMap::new();
    let Some(path_os) = std::env::var_os("PATH") else {
        return out;
    };
    let dirs: Vec<PathBuf> = std::env::split_paths(&path_os).collect();
    for &cand in candidates {
        let mut hits = Vec::new();
        for dir in &dirs {
            let p = dir.join(cand);
            if p.is_file() {
                hits.push(p.display().to_string());
            }
        }
        if !hits.is_empty() {
            out.insert(cand.to_owned(), hits);
        }
    }
    out
}

/// Zero-sized default host service runtime implementing [`super::ObserveService`],
/// [`super::RemediateService`], and [`super::ControlPlaneService`].
#[derive(Debug, Default, Clone, Copy)]
pub struct HostOpsRuntime;

impl HostOpsRuntime {
    /// Pure dependency-inversion composition root: bootstrap `maint-ops` with ANY caller-supplied
    /// [`maint_core::PlatformPorts`] (Windows, POSIX, or a brand-new custom Rust OS adapter)
    /// without coupling the caller to Win32 or POSIX internals.
    #[must_use]
    pub fn bootstrap_with_ports(ports: maint_core::PlatformPorts) -> Self {
        maint_core::register_platform_ports(ports);
        maint_remediate::init_remediate_hooks();
        Self
    }
}

/// Initialize process-wide host runtime adapters (native PAL, remediation hooks, console/signals).
pub fn init_host_runtime() {
    #[cfg(windows)]
    {
        maint_win32::init_win32_pal_ports();
        let _ = maint_data::register_hw_crc32c_backend(
            maint_win32::simd_crc32c::active_crc32c_hw_isa(),
            maint_win32::simd_crc32c::crc32c_update_hw,
        );
        maint_remediate::init_remediate_hooks();
        maint_win32::os_env::enable_utf8_console();
        maint_win32::sys_info::enable_ctrl_c_handler();
    }
    #[cfg(all(unix, not(windows)))]
    {
        maint_posix::init_posix_pal_ports();
        maint_remediate::init_remediate_hooks();
    }
    #[cfg(not(any(windows, unix)))]
    {
        maint_remediate::init_remediate_hooks();
    }
}

/// Flush buffered governance ledger batches and release idle caches before process exit.
pub fn flush_governance_caches() -> usize {
    maint_governance::shrink_governance_caches()
}

/// True if cooperative process stop (Ctrl-C / console break) has been signaled.
#[must_use]
pub fn stop_requested() -> bool {
    #[cfg(windows)]
    {
        maint_win32::stop_requested()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// True if current process token holds elevated privileges (via [`maint_core::PrivilegePort`]).
#[must_use]
pub fn is_current_process_admin() -> bool {
    maint_core::privilege_port().is_elevated()
}

/// Signal resident Dual-IL daemons to reload updated configuration overlays.
pub fn signal_daemons_reload(pol: &Policy) {
    #[cfg(windows)]
    {
        let _ = maint_win32::daemon_rt::signal_daemons_reload(pol);
    }
    #[cfg(not(windows))]
    {
        let _ = pol;
    }
}

/// Execute `action` under a cross-process named lock via [`maint_core::LockPort`] with bounded timeout.
pub fn with_named_mutex<T, F>(name: &str, timeout_ms: u32, action: F) -> Result<T>
where
    F: FnOnce() -> Result<T>,
{
    maint_core::with_named_lock(name, timeout_ms, action)
}

/// Read the latest CloudEvents push stream sequence number when `telemetry-digest` is enabled.
#[must_use]
pub fn read_latest_push_seq(out_dir: &Path) -> u64 {
    #[cfg(feature = "telemetry-digest")]
    {
        maint_observe::telemetry_digest::read_latest_push_seq(out_dir)
    }
    #[cfg(not(feature = "telemetry-digest"))]
    {
        let _ = out_dir;
        0
    }
}

/// Parse user-provided volume scan backend flag into the OS-agnostic [`maint_core::VolumeScanBackend`].
#[must_use]
pub fn parse_volume_scan_backend(raw: &str) -> maint_core::VolumeScanBackend {
    match raw.trim().to_ascii_lowercase().as_str() {
        "mft" | "mft_usn_enum" => maint_core::VolumeScanBackend::MftUsnEnum,
        "worksteal" | "walk" => maint_core::VolumeScanBackend::WorkstealDirWalk,
        _ => maint_core::VolumeScanBackend::Auto,
    }
}

/// Lossless Windows CLI byte decoding helper exposed for transport contract tests.
#[must_use]
pub fn decode_win_cli_bytes_with_codepages(bytes: &[u8], oem_cp: u32, ansi_cp: u32) -> String {
    #[cfg(windows)]
    {
        maint_win32::os_env::decode_win_cli_bytes_with_codepages(bytes, oem_cp, ansi_cp)
    }
    #[cfg(not(windows))]
    {
        let _ = (oem_cp, ansi_cp);
        String::from_utf8_lossy(bytes).into_owned()
    }
}

/// True when `path` resides on a ReFS volume supporting block-clone deduplication.
#[must_use]
pub fn is_refs_volume_path(path: &Path) -> bool {
    #[cfg(windows)]
    {
        maint_win32::is_refs_volume_path(path)
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        false
    }
}

/// Ingest gateway CSV into usage-ledger SQLite and build token analytics report.
pub fn run_token_ledger_sync(
    csv: Option<PathBuf>,
    full_sync: bool,
    main_dir: &Path,
    out_dir: &Path,
    dry_run: bool,
    approve: bool,
) -> Result<Value> {
    let ledger_p = usage_ledger_db_path(out_dir);
    let con = open_ledger(&ledger_p)?;
    let mut ingest_st = IngestStats {
        total_csv_rows: 0,
        inserted_rows: 0,
        window: None,
    };
    let csv_str = if let Some(p) = csv {
        fs::read_to_string(p).unwrap_or_default()
    } else {
        let policy = maint_core::config_plane::global_config_plane_pool()
            .snapshot_for(main_dir)?
            .policy;
        let Some(gw) = policy.session_governance.active_gateway() else {
            return Err(MaintError::InvalidConfig(
                "no enabled gateway profile configured for token-ledger CLI pull; pass `--csv <path>` or configure `session_governance.gateway_interop`"
                    .to_owned(),
            ));
        };
        let mut candidates: Vec<&str> = Vec::new();
        if !gw.executable.trim().is_empty() {
            candidates.push(gw.executable.trim());
        }
        for fb in &gw.fallback_executables {
            if !fb.trim().is_empty() {
                candidates.push(fb.trim());
            }
        }
        let bins = find_path_executables(&candidates);
        let gw_bin = candidates
            .iter()
            .find_map(|c| bins.get(*c).and_then(|v| v.first()).map(String::as_str))
            .or_else(|| candidates.first().copied())
            .ok_or_else(|| {
                MaintError::InvalidConfig(format!(
                    "gateway `{}` has no `executable` configured; pass `--csv <path>`",
                    gw.id
                ))
            })?;
        let (c, _) = pull_usage_incremental_with_args(&con, gw_bin, &gw.usage_csv_args, full_sync);
        c
    };
    if !csv_str.is_empty() {
        if !dry_run && approve {
            let _receipt = authorize_ops_mutation_req(
                main_dir,
                Some(out_dir),
                OpsMutationGateReq {
                    ctx: None,
                    action_name: "token_ledger.sync",
                    required_tier: AccessTier::ReversibleLocal,
                    approve: true,
                    target_paths: std::slice::from_ref(&ledger_p),
                    requires_safelist: false,
                },
            )?;
        }
        let mut exec_ctx = ExecutionContext::enter(
            None,
            None,
            None,
            ExposurePolicy {
                tier: AccessTier::ReversibleLocal,
                dry_run,
                approve,
                ..Default::default()
            },
            None,
        );
        ingest_st = ingest_usage_csv_with_ctx(&con, &csv_str, &mut exec_ctx)?;
    }
    let built = build_token_analytics(&con, out_dir, ingest_st, None)?;
    Ok(maint_core::to_json_value(built.report)?)
}

/// Service-layer facade for PATH executable shadow / collision inspection.
#[cfg(windows)]
#[must_use]
pub fn scan_path_executable_collisions(max_groups: usize) -> maint_win32::PathShadowAudit {
    maint_win32::sys_info::scan_path_executable_collisions(max_groups)
}

#[cfg(not(windows))]
#[must_use]
pub fn scan_path_executable_collisions(max_groups: usize) -> Value {
    let _ = max_groups;
    json!({
        "ok": true,
        "supported": false,
        "platform": maint_core::platform_ports().identity.id,
        "collisions": [],
    })
}

/// Service-layer facade for recent OS system event log sampling.
#[cfg(windows)]
#[must_use]
pub fn query_recent_system_events(
    lookback_hours: u32,
    max_samples: usize,
) -> maint_win32::sys_info::ReliabilityEventSummary {
    maint_win32::sys_info::query_recent_system_events(lookback_hours, max_samples)
}

#[cfg(not(windows))]
#[must_use]
pub fn query_recent_system_events(lookback_hours: u32, max_samples: usize) -> Value {
    let _ = (lookback_hours, max_samples);
    json!({
        "ok": true,
        "supported": false,
        "platform": maint_core::platform_ports().identity.id,
        "events": [],
    })
}

/// Service-layer facade for resident daemon reload signaling & verification.
pub fn trigger_daemon_reload_and_verify(main_dir: &Path, out_dir: &Path) -> Result<Value> {
    let _receipt = authorize_ops_mutation_req(
        main_dir,
        Some(out_dir),
        OpsMutationGateReq {
            ctx: None,
            action_name: "daemon.reload",
            required_tier: AccessTier::ReversibleLocal,
            approve: true,
            target_paths: &[],
            requires_safelist: false,
        },
    )?;
    #[cfg(windows)]
    {
        maint_win32::trigger_daemon_reload_and_verify(main_dir, out_dir)
    }
    #[cfg(not(windows))]
    {
        let _ = (main_dir, out_dir);
        Ok(json!({
            "ok": true,
            "supported": false,
            "platform": maint_core::platform_ports().identity.id,
        }))
    }
}
