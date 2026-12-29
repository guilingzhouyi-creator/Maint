use super::probes::{expand_home_path, scan_global_plugin_catalog};
use crate::json_extract::{val_f64, val_i64, val_str, val_str_arr};
use maint_core::config::{AgentAdapterSpec, ContextGovCfg};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct GatewaySavedStats {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub folds: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requests: Option<i64>,
    #[serde(rename = "savedChars", skip_serializing_if = "Option::is_none")]
    pub saved_chars: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usd: Option<f64>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct GatewayMcpAudit {
    #[serde(rename = "savedStats")]
    pub saved_stats: GatewaySavedStats,
    #[serde(rename = "mcpSchemaDirCount")]
    pub mcp_schema_dir_count: usize,
    #[serde(rename = "mcpSchemaBytes")]
    pub mcp_schema_bytes: u64,
    #[serde(rename = "staleMcpDirs")]
    pub stale_mcp_dirs: Vec<String>,
}

#[must_use]
pub fn audit_gateway_and_mcp(home: &Path) -> GatewayMcpAudit {
    audit_gateway_and_mcp_with_cfg(home, &ContextGovCfg::default(), &[])
}

#[must_use]
pub fn audit_gateway_and_mcp_with_cfg(
    home: &Path,
    cg: &ContextGovCfg,
    adapters: &[AgentAdapterSpec],
) -> GatewayMcpAudit {
    audit_gateway_and_mcp_for_main_dir(home, None, cg, adapters)
}

#[must_use]
pub fn audit_gateway_and_mcp_for_main_dir(
    home: &Path,
    main_dir: Option<&Path>,
    cg: &ContextGovCfg,
    adapters: &[AgentAdapterSpec],
) -> GatewayMcpAudit {
    let active_cfg = cg
        .enabled
        .unwrap_or(!cg.config_dir.trim().is_empty() || !cg.expected_mcp_servers.is_empty());
    let cfg_dir =
        (!cg.config_dir.trim().is_empty()).then(|| expand_home_path(cg.config_dir.trim(), home));
    let scan = cfg_dir
        .as_deref()
        .map(|cd| scan_global_plugin_catalog(cd, cg))
        .unwrap_or_default();
    audit_gateway_and_mcp_with_scan(
        home,
        main_dir,
        cg,
        adapters,
        active_cfg,
        cfg_dir.as_deref(),
        &scan.plugin_mcp_servers,
    )
}

pub(super) fn audit_gateway_and_mcp_with_scan(
    home: &Path,
    main_dir: Option<&Path>,
    cg: &ContextGovCfg,
    adapters: &[AgentAdapterSpec],
    active_cfg: bool,
    cfg_dir: Option<&Path>,
    plugin_mcp_servers: &[String],
) -> GatewayMcpAudit {
    let catalog = main_dir
        .and_then(|md| maint_core::cached_agent_catalog(md).ok())
        .map(|arc| (*arc).clone())
        .unwrap_or_else(|| maint_core::config::default_agent_catalog_doc().clone());
    let mut saved_stats = GatewaySavedStats::default();
    if !cg.mcp_registry_dir.trim().is_empty() {
        let reg_dir = expand_home_path(cg.mcp_registry_dir.trim(), home);
        for gw in &catalog.gateways {
            let stats_rel = gw.saved_stats_rel.trim();
            if stats_rel.is_empty() {
                continue;
            }
            let stats_p = reg_dir.join(stats_rel);
            if let Ok(b) = maint_core::sync::read_json_no_bom::<Value>(&stats_p) {
                let gross = val_i64(&b, "gross").unwrap_or(0);
                let net = val_i64(&b, "net").unwrap_or(0);
                saved_stats = GatewaySavedStats {
                    folds: Some(val_i64(&b, "folds").unwrap_or(0)),
                    requests: Some(val_i64(&b, "requests").unwrap_or(0)),
                    saved_chars: Some((gross - net).max(0)),
                    usd: Some(val_f64(&b, "usd").unwrap_or(0.0)),
                };
                break;
            }
        }
    }

    if !active_cfg {
        return GatewayMcpAudit {
            saved_stats,
            mcp_schema_dir_count: 0,
            mcp_schema_bytes: 0,
            stale_mcp_dirs: Vec::new(),
        };
    }

    let mut active_mcp: BTreeSet<String> = cg
        .expected_mcp_servers
        .iter()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();
    if let Some(cdir) = cfg_dir
        && let Ok(v) = maint_core::sync::read_json_no_bom::<Value>(&cdir.join("mcp_config.json"))
        && let Some(srvs) = v.get("mcpServers").and_then(Value::as_object)
    {
        for k in srvs.keys() {
            active_mcp.insert(k.clone());
        }
    }
    for gw in &catalog.gateways {
        if active_mcp.contains(&gw.id) {
            for bundled in &gw.bundled_mcp_servers {
                active_mcp.insert(bundled.clone());
            }
        }
    }
    for pm in plugin_mcp_servers {
        active_mcp.insert(pm.clone());
    }

    let mut stale_dirs = Vec::new();
    let mut total_mcp_bytes = 0u64;
    let mut dir_cnt = 0usize;
    for ad in adapters {
        if !ad.enabled || !ad.kind.eq_ignore_ascii_case("antigravity") {
            continue;
        }
        let schema_sub = if ad.mcp_schema_subdir.trim().is_empty() {
            "mcp"
        } else {
            ad.mcp_schema_subdir.trim()
        };
        for raw_sp in &ad.store_paths {
            let mcp_dir = expand_home_path(raw_sp.trim(), home).join(schema_sub);
            if let Ok(rd) = std::fs::read_dir(&mcp_dir) {
                let mut dirs: Vec<PathBuf> = rd
                    .flatten()
                    .map(|e| e.path())
                    .filter(|p| p.is_dir())
                    .collect();
                dirs.sort();
                dir_cnt += dirs.len();
                for d in dirs {
                    total_mcp_bytes =
                        total_mcp_bytes.saturating_add(super::probes::dir_files_size(&d));
                    let name = d
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("")
                        .to_owned();
                    if !active_mcp.contains(&name) {
                        stale_dirs.push(name);
                    }
                }
            }
        }
    }
    GatewayMcpAudit {
        saved_stats,
        mcp_schema_dir_count: dir_cnt,
        mcp_schema_bytes: total_mcp_bytes,
        stale_mcp_dirs: stale_dirs,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct SystemSyncAudit {
    #[serde(rename = "autogcPresent")]
    pub autogc_present: bool,
    #[serde(rename = "auditPresent")]
    pub audit_present: bool,
    #[serde(rename = "autogcAt", skip_serializing_if = "Option::is_none")]
    pub autogc_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub watermark: Option<String>,
    #[serde(rename = "systemFreeGib", skip_serializing_if = "Option::is_none")]
    pub system_free_gb: Option<f64>,
    #[serde(rename = "devFreeGib", skip_serializing_if = "Option::is_none")]
    pub dev_free_gb: Option<f64>,
    #[serde(rename = "safeNowGb", skip_serializing_if = "Option::is_none")]
    pub safe_now_gb: Option<f64>,
    #[serde(rename = "safeNowIds", default)]
    pub safe_now_ids: Vec<String>,
    #[serde(rename = "reclaimableGb", skip_serializing_if = "Option::is_none")]
    pub reclaimable_gb: Option<f64>,
    #[serde(rename = "dormantCount", skip_serializing_if = "Option::is_none")]
    pub dormant_count: Option<i64>,
    #[serde(rename = "auditAt", skip_serializing_if = "Option::is_none")]
    pub audit_at: Option<String>,
    #[serde(rename = "auditScope", skip_serializing_if = "Option::is_none")]
    pub audit_scope: Option<String>,
    #[serde(rename = "auditVerdict", skip_serializing_if = "Option::is_none")]
    pub audit_verdict: Option<String>,
    #[serde(
        rename = "auditConstraintsPass",
        skip_serializing_if = "Option::is_none"
    )]
    pub audit_constraints_pass: Option<i64>,
    #[serde(
        rename = "auditConstraintsTot",
        skip_serializing_if = "Option::is_none"
    )]
    pub audit_constraints_tot: Option<i64>,
    #[serde(rename = "auditWarnErr24h", skip_serializing_if = "Option::is_none")]
    pub audit_warn_err_24h: Option<i64>,
    #[serde(rename = "auditIncidents", skip_serializing_if = "Option::is_none")]
    pub audit_incidents: Option<i64>,
}

#[must_use]
pub fn audit_system_and_gc_state(out_dir: &Path) -> SystemSyncAudit {
    let op = maint_core::OutPaths::new(out_dir);
    let ag_p = op.autogc_latest_json();
    let au_p = op.audit_latest_json();
    let mut info = SystemSyncAudit {
        autogc_present: ag_p.is_file(),
        audit_present: au_p.is_file(),
        ..Default::default()
    };
    if let Ok(ag) = maint_core::sync::read_json_no_bom::<Value>(&ag_p) {
        info.autogc_at = val_str(&ag, "generatedAt");
        info.watermark = val_str(&ag, "watermark");
        if let Some(drv) = ag.get("drives") {
            info.system_free_gb = val_f64(drv, "systemFreeGib");
            info.dev_free_gb = val_f64(drv, "devFreeGib");
        }
        if let Some(tri) = ag.get("triage") {
            info.safe_now_gb = val_f64(tri, "safeNowGb");
            info.safe_now_ids = val_str_arr(tri, "safeNowIds");
        }
        if let Some(sum) = ag.get("summary") {
            info.reclaimable_gb = val_f64(sum, "reclaimableGb");
            info.dormant_count = val_i64(sum, "dormantCount");
        }
    }
    if let Ok(au) = maint_core::sync::read_json_no_bom::<Value>(&au_p) {
        info.audit_at = val_str(&au, "generatedAt");
        info.audit_scope = val_str(&au, "scope");
        if let Some(tri) = au.get("triage") {
            info.audit_verdict = val_str(tri, "verdict");
            info.audit_constraints_pass = val_i64(tri, "constraintsPass");
            info.audit_constraints_tot = val_i64(tri, "constraintsTot");
        }
        if let Some(lh) = au.get("logsHealth") {
            info.audit_warn_err_24h = Some(val_i64(lh, "warnError24h").unwrap_or(0));
            info.audit_incidents = Some(val_i64(lh, "incidentBundles").unwrap_or(0));
        }
    }
    info
}
