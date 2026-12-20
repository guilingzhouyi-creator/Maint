use super::dto::CatalogOverridesView;
use maint_core::config::{CatalogOverridesDoc, LoggingPolicy, NetworkConfig, merge_json_overlay};
use maint_core::config_plane::{ConfigDomainId, global_config_plane_pool};
use maint_core::sync::read_json_no_bom;
use maint_core::{HomePaths, MaintError, OutPaths, Policy, Result, to_json_value};
use maint_governance::{GovernancePresetId, SecurityGovernanceProfileV4};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::path::{Path, PathBuf};

pub const FILE_GOVERNANCE_PROFILE_JSON: &str = "governance-profile.json";
pub const FILE_GOVERNANCE_PROFILE_LOCAL_JSON: &str = "governance-profile.local.json";
pub const FILE_INTEGRATIONS_JSON: &str = "integrations.json";
pub const FILE_INTEGRATIONS_LOCAL_JSON: &str = "integrations.local.json";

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

/// Canonical 8-target host configuration identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConfigTargetKind {
    Policy,
    Network,
    LoggingPolicy,
    CatalogOverrides,
    ThirdPartyExtensions,
    GovernanceProfile,
    DocsContract,
    Integrations,
}

impl ConfigTargetKind {
    pub const ALL: [Self; 8] = [
        Self::Policy,
        Self::Network,
        Self::LoggingPolicy,
        Self::CatalogOverrides,
        Self::ThirdPartyExtensions,
        Self::GovernanceProfile,
        Self::DocsContract,
        Self::Integrations,
    ];

    #[must_use]
    pub const fn id(self) -> &'static str {
        match self {
            Self::Policy => "policy",
            Self::Network => "network",
            Self::LoggingPolicy => "logging_policy",
            Self::CatalogOverrides => "catalog_overrides",
            Self::ThirdPartyExtensions => "third_party_extensions",
            Self::GovernanceProfile => "governance_profile",
            Self::DocsContract => "docs_contract",
            Self::Integrations => "integrations",
        }
    }

    #[must_use]
    pub const fn has_local_overlay(self) -> bool {
        matches!(
            self,
            Self::Policy
                | Self::Network
                | Self::LoggingPolicy
                | Self::GovernanceProfile
                | Self::Integrations
        )
    }

    #[must_use]
    pub const fn is_overlay_only_target(self) -> bool {
        matches!(self, Self::CatalogOverrides)
    }

    #[must_use]
    pub const fn default_domain_id(self) -> &'static str {
        match self {
            Self::Policy => ConfigDomainId::CoreHost.id(),
            Self::Network => ConfigDomainId::Network.id(),
            Self::LoggingPolicy => ConfigDomainId::ObservabilityLogs.id(),
            Self::CatalogOverrides | Self::GovernanceProfile | Self::DocsContract => {
                ConfigDomainId::GovernanceSsot.id()
            }
            Self::ThirdPartyExtensions | Self::Integrations => ConfigDomainId::UserExtensions.id(),
        }
    }

    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "policy" | "policy.json" => Ok(Self::Policy),
            "network" | "network.json" => Ok(Self::Network),
            "logging_policy" | "logging" | "logging-policy" | "logging-policy.json" => {
                Ok(Self::LoggingPolicy)
            }
            "catalog_overrides" | "catalog-overrides" | "catalog-overrides.local.json" => {
                Ok(Self::CatalogOverrides)
            }
            "third_party_extensions"
            | "third-party-extensions"
            | "extensions"
            | "third-party-extensions.json" => Ok(Self::ThirdPartyExtensions),
            "governance_profile" | "governance-profile" | "governance-profile.json" => {
                Ok(Self::GovernanceProfile)
            }
            "docs_contract" | "docs-contract" | "docs-contract.json" => Ok(Self::DocsContract),
            "integrations" | "integrations.json" => Ok(Self::Integrations),
            other => Err(MaintError::InvalidConfig(format!(
                "unknown config target `{other}` (expected policy|network|logging_policy|catalog_overrides|third_party_extensions|governance_profile|docs_contract|integrations)"
            ))),
        }
    }
}

#[must_use]
pub const fn target_from_domain(domain: ConfigDomainId) -> ConfigTargetKind {
    match domain {
        ConfigDomainId::CoreHost
        | ConfigDomainId::StorageGc
        | ConfigDomainId::DaemonRuntime
        | ConfigDomainId::SessionsMemory => ConfigTargetKind::Policy,
        ConfigDomainId::Network => ConfigTargetKind::Network,
        ConfigDomainId::ObservabilityLogs => ConfigTargetKind::LoggingPolicy,
        ConfigDomainId::GovernanceSsot => ConfigTargetKind::CatalogOverrides,
        ConfigDomainId::UserExtensions => ConfigTargetKind::ThirdPartyExtensions,
    }
}

pub fn resolve_target_and_domain(
    target_opt: Option<&str>,
    domain_opt: Option<&str>,
    pointer_opt: Option<&str>,
) -> Result<(ConfigTargetKind, Option<ConfigDomainId>, String)> {
    let dom = match domain_opt.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => Some(ConfigDomainId::parse(raw)?),
        None => None,
    };
    let target = if let Some(d) = dom {
        let implied = target_from_domain(d);
        if let Some(t_raw) = target_opt.map(str::trim).filter(|s| !s.is_empty()) {
            let explicit = ConfigTargetKind::parse(t_raw)?;
            let compatible = explicit == implied
                || (d == ConfigDomainId::GovernanceSsot
                    && matches!(
                        explicit,
                        ConfigTargetKind::GovernanceProfile | ConfigTargetKind::DocsContract
                    ))
                || (d == ConfigDomainId::UserExtensions
                    && explicit == ConfigTargetKind::Integrations);
            if !compatible {
                return Err(MaintError::InvalidConfig(format!(
                    "domain `{}` maps to target `{}`, conflicting with explicit target `{}`",
                    d.id(),
                    implied.id(),
                    explicit.id()
                )));
            }
            explicit
        } else {
            implied
        }
    } else if let Some(t_raw) = target_opt.map(str::trim).filter(|s| !s.is_empty()) {
        ConfigTargetKind::parse(t_raw)?
    } else {
        ConfigTargetKind::Policy
    };
    let ptr = pointer_opt.map(str::trim).unwrap_or("").to_owned();
    Ok((target, dom, ptr))
}

#[must_use]
pub fn resolve_target_paths_with_out(
    main_dir: &Path,
    out_dir: &Path,
    target: ConfigTargetKind,
) -> (PathBuf, PathBuf) {
    let hp = HomePaths::new(main_dir);
    let cfg_dir = hp.config_dir();
    match target {
        ConfigTargetKind::Policy => (hp.policy(), hp.policy_local()),
        ConfigTargetKind::Network => (hp.network(), hp.network_local()),
        ConfigTargetKind::LoggingPolicy => (hp.logging_policy(), hp.logging_policy_local()),
        ConfigTargetKind::CatalogOverrides => {
            (hp.catalog_overrides(), hp.catalog_overrides_local())
        }
        ConfigTargetKind::ThirdPartyExtensions => {
            let p = OutPaths::new(out_dir).third_party_extensions();
            (p.clone(), p)
        }
        ConfigTargetKind::GovernanceProfile => (
            cfg_dir.join(FILE_GOVERNANCE_PROFILE_JSON),
            cfg_dir.join(FILE_GOVERNANCE_PROFILE_LOCAL_JSON),
        ),
        ConfigTargetKind::DocsContract => {
            let p = hp.docs_contract();
            (p.clone(), p)
        }
        ConfigTargetKind::Integrations => (
            cfg_dir.join(FILE_INTEGRATIONS_JSON),
            cfg_dir.join(FILE_INTEGRATIONS_LOCAL_JSON),
        ),
    }
}

pub fn resolve_target_paths(main_dir: &Path, target: ConfigTargetKind) -> (PathBuf, PathBuf) {
    let out_dir = maint_core::discovery::resolve_out_dir_from_home(main_dir, None);
    resolve_target_paths_with_out(main_dir, &out_dir, target)
}

fn catalog_overrides_view_json(main_dir: &Path, ov_doc: &CatalogOverridesDoc) -> Value {
    let net_enabled = global_config_plane_pool()
        .snapshot_for(main_dir)
        .is_ok_and(|s| s.network.profile.enabled);
    to_json_value(CatalogOverridesView {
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

pub fn load_default_json(main_dir: &Path, target: ConfigTargetKind) -> Result<Value> {
    let val = match target {
        ConfigTargetKind::Policy => maint_core::to_json_value(Policy::default())?,
        ConfigTargetKind::Network => maint_core::to_json_value(NetworkConfig::default())?,
        ConfigTargetKind::LoggingPolicy => maint_core::to_json_value(LoggingPolicy::default())?,
        ConfigTargetKind::CatalogOverrides => {
            catalog_overrides_view_json(main_dir, &CatalogOverridesDoc::default())
        }
        ConfigTargetKind::ThirdPartyExtensions => {
            maint_core::to_json_value(maint_core::ThirdPartyExtensionsDoc::default())?
        }
        ConfigTargetKind::GovernanceProfile => maint_core::to_json_value(
            SecurityGovernanceProfileV4::from_preset(GovernancePresetId::AgentSandbox),
        )?,
        ConfigTargetKind::DocsContract => {
            let mut dc = maint_core::config::DocsContractCfg::default();
            if dc.schema == 0 {
                dc.schema = 1;
            }
            maint_core::to_json_value(dc)?
        }
        ConfigTargetKind::Integrations => maint_core::to_json_value(IntegrationsCfg::default())?,
    };
    Ok(val)
}

pub fn load_base_json(
    main_dir: &Path,
    target: ConfigTargetKind,
    base_path: &Path,
) -> Result<Value> {
    if (target.has_local_overlay() || target == ConfigTargetKind::DocsContract)
        && base_path.is_file()
    {
        return read_json_no_bom(base_path);
    }
    if target == ConfigTargetKind::ThirdPartyExtensions
        && let Some(doc) = maint_core::config::read_optional_overlay(base_path)?
    {
        return Ok(doc);
    }
    load_default_json(main_dir, target)
}

pub fn load_overlay_json(local_path: &Path) -> Result<Value> {
    Ok(maint_core::config::read_optional_overlay(local_path)?
        .unwrap_or_else(|| Value::Object(Map::new())))
}

pub fn load_effective_target_json(
    main_dir: &Path,
    target: ConfigTargetKind,
    base_p: &Path,
    local_p: &Path,
) -> Result<Value> {
    if target == ConfigTargetKind::CatalogOverrides {
        let ov_doc = CatalogOverridesDoc::load_optional(local_p)?;
        return Ok(catalog_overrides_view_json(main_dir, &ov_doc));
    }
    let mut eff = load_base_json(main_dir, target, base_p)?;
    if target.has_local_overlay() {
        let ov = load_overlay_json(local_p)?;
        merge_json_overlay(&mut eff, ov);
    }
    Ok(eff)
}
