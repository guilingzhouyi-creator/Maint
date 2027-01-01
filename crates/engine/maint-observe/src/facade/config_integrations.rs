//! Typed configuration struct for `integrations(.local).json`, extended config filenames,
//! and catalog-overrides view projection shared across Observe and Ops.

use maint_core::config::CatalogOverridesDoc;
use maint_core::config_plane::global_config_plane_pool;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::Path;

pub const FILE_GOVERNANCE_PROFILE_JSON: &str = "governance-profile.json";
pub const FILE_GOVERNANCE_PROFILE_LOCAL_JSON: &str = "governance-profile.local.json";
pub const FILE_INTEGRATIONS_JSON: &str = "integrations.json";
pub const FILE_INTEGRATIONS_LOCAL_JSON: &str = "integrations.local.json";

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CatalogOverridesView<'a, A, G, E, PS, PR, TP> {
    schema: u32,
    updated: &'a str,
    agent_catalog: A,
    governance_matrix: G,
    elevation_registry: E,
    proxy_stacks: &'a PS,
    port_app_rules: &'a PR,
    toolchain_probes: &'a TP,
}

pub(super) fn catalog_overrides_view_json(main_dir: &Path, ov_doc: &CatalogOverridesDoc) -> Value {
    let net_enabled = global_config_plane_pool()
        .snapshot_for(main_dir)
        .is_ok_and(|s| s.network.profile.enabled);
    maint_core::to_json_value(CatalogOverridesView {
        schema: ov_doc.schema,
        updated: &ov_doc.updated,
        agent_catalog: ov_doc.apply_to_agent_catalog(),
        governance_matrix: ov_doc.apply_to_governance_matrix(),
        elevation_registry: ov_doc.apply_to_elevation_registry(net_enabled, main_dir),
        proxy_stacks: &ov_doc.proxy_stacks,
        port_app_rules: &ov_doc.port_app_rules,
        toolchain_probes: &ov_doc.toolchain_probes,
    })
    .unwrap_or(Value::Null)
}

/// Typed configuration struct for `integrations(.local).json` aligned with Draft 2020-12 schema.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct IntegrationsCfg {
    pub schema: u32,
    pub updated: String,
    pub webhooks: Vec<IntegrationWebhookCfg>,
    pub otlp_endpoints: Vec<IntegrationOtlpCfg>,
    pub mcp_servers: Vec<IntegrationMcpServerCfg>,
    pub memory_bridge: IntegrationMemoryBridgeCfg,
    pub external_sources: Vec<IntegrationExternalSourceCfg>,
}

impl Default for IntegrationsCfg {
    fn default() -> Self {
        Self {
            schema: 1,
            updated: String::new(),
            webhooks: Vec::new(),
            otlp_endpoints: Vec::new(),
            mcp_servers: Vec::new(),
            memory_bridge: IntegrationMemoryBridgeCfg::default(),
            external_sources: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct IntegrationWebhookCfg {
    pub id: String,
    pub url: String,
    pub enabled: bool,
    pub events: Vec<String>,
    pub timeout_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct IntegrationOtlpCfg {
    pub id: String,
    pub url: String,
    pub enabled: bool,
    pub bearer_env: String,
    pub timeout_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct IntegrationMcpServerCfg {
    pub id: String,
    pub endpoint: String,
    pub transport: String,
    pub enabled: bool,
    pub audience: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct IntegrationMemoryBridgeCfg {
    pub enabled: bool,
    pub target_paths: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct IntegrationExternalSourceCfg {
    pub id: String,
    pub path: String,
    pub origin: String,
}
