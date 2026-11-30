pub mod governance_cfg;
pub mod logging_cfg;
pub mod network_cfg;
pub mod policy;

use std::path::Path;

pub const DEFAULT_OUT_DIR: &str = r"%LOCALAPPDATA%\PC-Maintenance";
pub const DEFAULT_PROXYPAIR_DIR: &str = r"%LOCALAPPDATA%\AntigravityProxyPair";

pub use governance_cfg::{
    DocsContractCfg, ElevationRegistry, ElevationTaskEntry, ElevationTiers,
    GovernanceConstraintSpec, GovernanceMatrix,
};
pub use logging_cfg::{DistillCfg, LifecycleCfg, LoggingPolicy};
pub use network_cfg::{
    BandInfo, BandPlanEntry, DnsDohConfig, DnsHealthState, DohEndpointSet, DohRotationCfg,
    EphemeralPolicies, ExternalDynamicSvc, PortRole, PortsBridges, PortsConfig, RegisteredService,
    RetiredPort, WslPortProxyCfg,
};
pub use policy::{
    AgentAdapterSpec, AutoGcCfg, ContextGovCfg, DaemonScheduleCfg, DevMemorySyncCfg,
    DohDefaultsCfg, GeminiGovCfg, InferenceGovCfg, MemoryBridgeCfg, NetworkProfileCfg, Policy,
    RuntimeMonCfg, SystemTuningCfg, ThresholdsCfg, WorkspaceAliasCfg, WslGovCfg,
};

#[inline]
#[must_use]
pub fn or_pos_f64(val: f64, default: f64) -> f64 {
    if val > 0.0 { val } else { default }
}

#[inline]
#[must_use]
pub fn or_pos_u32(val: u32, default: u32) -> u32 {
    if val > 0 { val } else { default }
}

#[inline]
#[must_use]
pub fn or_pos_u64(val: u64, default: u64) -> u64 {
    if val > 0 { val } else { default }
}

#[inline]
#[must_use]
pub fn or_pos_usize(val: usize, default: usize) -> usize {
    if val > 0 { val } else { default }
}

/// Expand `%VAR%` environment placeholders using case-insensitive lookup matching Windows `[Environment]::ExpandEnvironmentVariables`.
#[must_use]
pub fn expand_env_vars(raw: &str) -> String {
    if !raw.contains('%') {
        return raw.to_owned();
    }
    let bytes = raw.as_bytes();
    let mut out = String::with_capacity(raw.len() + 32);
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if let Some(rel_end) = raw[i + 1..].find('%') {
                let end = i + 1 + rel_end;
                let key = &raw[i + 1..end];
                if !key.is_empty() && !key.contains(['\\', '/', ' ']) {
                    if let Some(val) = lookup_env_ci(key) {
                        out.push_str(&val);
                        i = end + 1;
                        continue;
                    }
                }
            }
        }
        if let Some(ch) = raw[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }
    out
}

fn lookup_env_ci(target: &str) -> Option<String> {
    if let Ok(v) = std::env::var(target) {
        return Some(v);
    }
    for (k, v) in std::env::vars_os() {
        if let Some(ks) = k.to_str() {
            if ks.eq_ignore_ascii_case(target) {
                return Some(v.to_string_lossy().into_owned());
            }
        }
    }
    None
}

/// Normalize Windows path for case-insensitive prefix comparisons (strips trailing slash except `X:\`).
#[must_use]
pub fn normalize_win_path(p: &Path) -> String {
    let raw = p.to_string_lossy().replace('/', "\\");
    let stripped = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    if stripped.len() > 3 {
        stripped.trim_end_matches('\\').to_owned()
    } else {
        stripped.to_owned()
    }
}
