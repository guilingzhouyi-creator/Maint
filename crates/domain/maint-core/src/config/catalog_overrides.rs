use crate::config::governance_cfg::{
    DeclarativeConstraintRule, ElevationRegistry, ElevationTiers, GovernanceConstraintSpec,
    GovernanceMatrix,
};
use crate::config::policy::AgentAdapterSpec;
use crate::config::session_cfg::{
    AgentCatalogDoc, GatewayInteropProfileCfg, default_agent_catalog_doc,
};
use crate::error::Result;
use serde::{Deserialize, Serialize};
use std::path::Path;

pub const CATALOG_OVERRIDES_SCHEMA: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct AgentCatalogOverrideCfg {
    pub adapters: Vec<AgentAdapterSpec>,
    pub gateways: Vec<GatewayInteropProfileCfg>,
    pub disable_adapters: Vec<String>,
    pub disable_gateways: Vec<String>,
    pub default_noise_keywords: Vec<String>,
    pub default_boilerplate_markers: Vec<String>,
    pub default_artifact_prefixes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default)]
pub struct ProxyStackOverrideSpec {
    pub id: String,
    pub label: String,
    pub process_names: Vec<String>,
    pub default_ports: Vec<u16>,
    pub default_protocol: String,
    pub is_bridge: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default)]
pub struct ProxyStackCatalogOverrideCfg {
    pub disable_ids: Vec<String>,
    pub stacks: Vec<ProxyStackOverrideSpec>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default)]
pub struct PortAppRuleOverrideSpec {
    pub process_substr: String,
    pub category_id: String,
    pub band_id: String,
    pub protocol: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default)]
pub struct ToolchainProbeSpec {
    pub id: String,
    pub executable: String,
    pub tz_args: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct GovernanceMatrixOverrideCfg {
    pub constraints: Vec<GovernanceConstraintSpec>,
    #[serde(
        rename = "declarativeRules",
        default,
        skip_serializing_if = "Vec::is_empty"
    )]
    pub declarative_rules: Vec<DeclarativeConstraintRule>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ElevationRegistryOverrideCfg {
    pub tiers: ElevationTiers,
    #[serde(rename = "adminScripts")]
    pub admin_scripts: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default, rename_all = "camelCase")]
pub struct CleanCatalogOverrideCfg {
    pub disabled_packs: Vec<String>,
    pub disabled_rules: Vec<String>,
    pub enable_packs: Vec<String>,
}

/// Sparse host-local overrides for compiled-in SSOT catalogs (`config\catalog-overrides.local.json`).
///
/// Replaces static baseline files (`agent-catalog.json`, `governance-matrix.json`, `elevation-registry.json`)
/// in `<MAINT_HOME>\config\` so clean installs ship zero large static catalog duplicates.
#[derive(Debug, Clone, Serialize)]
#[serde(default)]
pub struct CatalogOverridesDoc {
    pub schema: u32,
    pub updated: String,
    #[serde(rename = "agentCatalog", skip_serializing_if = "Option::is_none")]
    pub agent_catalog: Option<AgentCatalogOverrideCfg>,
    #[serde(rename = "governanceMatrix", skip_serializing_if = "Option::is_none")]
    pub governance_matrix: Option<GovernanceMatrixOverrideCfg>,
    #[serde(rename = "elevationRegistry", skip_serializing_if = "Option::is_none")]
    pub elevation_registry: Option<ElevationRegistryOverrideCfg>,
    #[serde(rename = "proxyStacks", skip_serializing_if = "Option::is_none")]
    pub proxy_stacks: Option<ProxyStackCatalogOverrideCfg>,
    #[serde(rename = "cleanCatalog", skip_serializing_if = "Option::is_none")]
    pub clean_catalog: Option<CleanCatalogOverrideCfg>,
    #[serde(
        rename = "servicePauseAllowlist",
        skip_serializing_if = "Vec::is_empty",
        default
    )]
    pub service_pause_allowlist: Vec<String>,
    #[serde(
        rename = "portAppRules",
        skip_serializing_if = "Vec::is_empty",
        default
    )]
    pub port_app_rules: Vec<PortAppRuleOverrideSpec>,
    #[serde(
        rename = "toolchainProbes",
        skip_serializing_if = "Vec::is_empty",
        default
    )]
    pub toolchain_probes: Vec<ToolchainProbeSpec>,
}

impl Default for CatalogOverridesDoc {
    fn default() -> Self {
        Self {
            schema: CATALOG_OVERRIDES_SCHEMA,
            updated: String::new(),
            agent_catalog: None,
            governance_matrix: None,
            elevation_registry: None,
            proxy_stacks: None,
            clean_catalog: None,
            service_pause_allowlist: Vec::new(),
            port_app_rules: Vec::new(),
            toolchain_probes: Vec::new(),
        }
    }
}

impl CatalogOverridesDoc {
    /// Load sparse `<main_dir>\config\catalog-overrides.local.json`, returning empty defaults when absent.
    pub fn load_from_main_dir(main_dir: &Path) -> Result<Self> {
        let p = super::HomePaths::new(main_dir).catalog_overrides_local();
        Self::load_optional(&p)
    }

    pub fn load_optional(path: &Path) -> Result<Self> {
        Ok(super::read_optional_overlay(path)?
            .map(|v| super::parse_json_value(&v))
            .transpose()?
            .unwrap_or_default())
    }

    /// Return `true` when all override sections are unset/empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.agent_catalog.is_none()
            && self.governance_matrix.is_none()
            && self.elevation_registry.is_none()
            && self.proxy_stacks.is_none()
            && self.clean_catalog.is_none()
            && self.service_pause_allowlist.is_empty()
            && self.port_app_rules.is_empty()
            && self.toolchain_probes.is_empty()
    }

    /// Materialize the effective [`AgentCatalogDoc`] by overlaying sparse host overrides onto the compiled-in catalog.
    #[must_use]
    pub fn apply_to_agent_catalog(&self) -> AgentCatalogDoc {
        let mut doc = default_agent_catalog_doc().clone();
        if let Some(ref ov) = self.agent_catalog {
            for ad_id in &ov.disable_adapters {
                doc.adapters
                    .retain(|a| !a.id.eq_ignore_ascii_case(ad_id.trim()));
            }
            for gw_id in &ov.disable_gateways {
                doc.gateways
                    .retain(|g| !g.id.eq_ignore_ascii_case(gw_id.trim()));
            }
            for ad in &ov.adapters {
                if let Some(slot) = doc
                    .adapters
                    .iter_mut()
                    .find(|x| x.id.eq_ignore_ascii_case(&ad.id))
                {
                    *slot = ad.clone();
                } else {
                    doc.adapters.push(ad.clone());
                }
            }
            for gw in &ov.gateways {
                if let Some(slot) = doc
                    .gateways
                    .iter_mut()
                    .find(|x| x.id.eq_ignore_ascii_case(&gw.id))
                {
                    *slot = gw.clone();
                } else {
                    doc.gateways.push(gw.clone());
                }
            }
            if !ov.default_noise_keywords.is_empty() {
                doc.default_noise_keywords = ov.default_noise_keywords.clone();
            }
            if !ov.default_boilerplate_markers.is_empty() {
                doc.default_boilerplate_markers = ov.default_boilerplate_markers.clone();
            }
            if !ov.default_artifact_prefixes.is_empty() {
                doc.default_artifact_prefixes = ov.default_artifact_prefixes.clone();
            }
        }
        doc
    }

    /// Materialize the effective [`GovernanceMatrix`] by overlaying sparse constraint overrides onto `default_baseline()`.
    #[must_use]
    pub fn apply_to_governance_matrix(&self) -> GovernanceMatrix {
        let mut matrix = GovernanceMatrix::default_baseline();
        if let Some(ref ov) = self.governance_matrix {
            for c in &ov.constraints {
                if let Some(slot) = matrix
                    .constraints
                    .iter_mut()
                    .find(|x| x.id.eq_ignore_ascii_case(&c.id))
                {
                    *slot = c.clone();
                } else {
                    matrix.constraints.push(c.clone());
                }
            }
            for dr in &ov.declarative_rules {
                if let Some(slot) = matrix
                    .declarative_rules
                    .iter_mut()
                    .find(|x| x.id.eq_ignore_ascii_case(&dr.id))
                {
                    *slot = dr.clone();
                } else {
                    matrix.declarative_rules.push(dr.clone());
                }
            }
        }
        matrix
    }

    /// Materialize the effective [`ElevationRegistry`] by overlaying sparse host task/adminScript overrides onto capabilities defaults.
    #[must_use]
    pub fn apply_to_elevation_registry(
        &self,
        proxy_configured: bool,
        main_dir: &Path,
    ) -> ElevationRegistry {
        let mut reg = ElevationRegistry::default_for_capabilities(proxy_configured, main_dir);
        if let Some(ref ov) = self.elevation_registry {
            if !ov.admin_scripts.is_empty() {
                reg.admin_scripts = ov.admin_scripts.clone();
            }
            merge_task_entries(&mut reg.tiers.tier0_user, &ov.tiers.tier0_user);
            merge_task_entries(
                &mut reg.tiers.tier1_scheduled_limited,
                &ov.tiers.tier1_scheduled_limited,
            );
            merge_task_entries(
                &mut reg.tiers.tier1_scheduled_highest,
                &ov.tiers.tier1_scheduled_highest,
            );
            if !ov.tiers.tier2_batch_order.is_empty() {
                reg.tiers.tier2_batch_order = ov.tiers.tier2_batch_order.clone();
            }
            if !ov.tiers.tier3_standalone_human_gate.is_empty() {
                reg.tiers.tier3_standalone_human_gate =
                    ov.tiers.tier3_standalone_human_gate.clone();
            }
        }
        reg
    }
}

fn merge_task_entries(
    dst: &mut Vec<crate::config::governance_cfg::ElevationTaskEntry>,
    extra: &[crate::config::governance_cfg::ElevationTaskEntry],
) {
    for item in extra {
        let norm = item.task_name.trim().trim_start_matches('\\');
        if let Some(slot) = dst.iter_mut().find(|x| {
            x.task_name
                .trim()
                .trim_start_matches('\\')
                .eq_ignore_ascii_case(norm)
        }) {
            *slot = item.clone();
        } else {
            dst.push(item.clone());
        }
    }
}
