use super::config_integrations::catalog_overrides_view_json;
pub use super::config_integrations::{
    FILE_GOVERNANCE_PROFILE_JSON, FILE_GOVERNANCE_PROFILE_LOCAL_JSON, FILE_INTEGRATIONS_JSON,
    FILE_INTEGRATIONS_LOCAL_JSON, IntegrationExternalSourceCfg, IntegrationMcpServerCfg,
    IntegrationMemoryBridgeCfg, IntegrationOtlpCfg, IntegrationWebhookCfg, IntegrationsCfg,
};
use maint_core::config::{CatalogOverridesDoc, LoggingPolicy, NetworkConfig, merge_json_overlay};
use maint_core::config_plane::{
    ConfigDomainId, build_domain_inventory, domain_spec, global_config_plane_pool,
};
use maint_core::pool::read_json_pointer_value;
use maint_core::sync::read_json_no_bom;
use maint_core::{HomePaths, MaintError, OutPaths, Policy, Result};
use maint_governance_core::{GovernancePresetId, SecurityGovernanceProfile};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::{Path, PathBuf};

/// Consolidated 8-target host configuration plane identifiers (SSOT shared by Observe, Open Bus, and Ops).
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

/// Projection view when reading a config domain or target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ConfigReadView {
    #[default]
    Effective,
    Base,
    LocalOverlay,
}

impl ConfigReadView {
    pub fn parse(raw: Option<&str>) -> Result<Self> {
        match raw.map(str::trim).filter(|s| !s.is_empty()) {
            None | Some("effective") => Ok(Self::Effective),
            Some("base") => Ok(Self::Base),
            Some("local_overlay" | "local" | "overlay") => Ok(Self::LocalOverlay),
            Some(other) => Err(MaintError::InvalidConfig(format!(
                "unknown config view `{other}` (expected effective|base|local_overlay)"
            ))),
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Effective => "effective",
            Self::Base => "base",
            Self::LocalOverlay => "local_overlay",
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
            SecurityGovernanceProfile::from_preset(GovernancePresetId::AgentSandbox),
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
        .unwrap_or_else(|| Value::Object(Default::default())))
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

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ConfigDomainsDaemonMeta<'a> {
    sys_config_generation: &'a Value,
    user_config_generation: &'a Value,
    sys_hot_reload_lkg: &'a Value,
    user_hot_reload_lkg: &'a Value,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ConfigDomainsPayload<'a, G, D> {
    ok: bool,
    schema_version: &'static str,
    maint_home: String,
    out_dir: String,
    generations: Option<G>,
    loaded_from_lkg: bool,
    last_error: Option<&'a str>,
    domains_count: usize,
    domains: D,
    daemons: ConfigDomainsDaemonMeta<'a>,
}

/// Build unified 8-domain configuration plane inventory + daemon generations payload.
#[must_use]
pub fn build_config_domains_payload(main_dir: &Path, out_dir: &Path) -> Value {
    let domains = build_domain_inventory(main_dir, Some(out_dir));
    let plane_meta = global_config_plane_pool().snapshot_for(main_dir).ok();
    let daemons = maint_core::platform_ports()
        .daemon_control
        .build_daemon_status_payload(main_dir, out_dir);
    let domains_count = domains.len();
    maint_core::to_json_value(ConfigDomainsPayload {
        ok: true,
        schema_version: "1.0",
        maint_home: main_dir.display().to_string(),
        out_dir: out_dir.display().to_string(),
        generations: plane_meta.as_ref().map(|s| s.generations),
        loaded_from_lkg: plane_meta.as_ref().is_some_and(|s| s.loaded_from_lkg),
        last_error: plane_meta.as_ref().and_then(|s| s.last_error.as_deref()),
        domains_count,
        domains,
        daemons: ConfigDomainsDaemonMeta {
            sys_config_generation: daemons
                .pointer("/sysDaemon/snapshot/configGeneration")
                .unwrap_or(&Value::Null),
            user_config_generation: daemons
                .pointer("/userDaemon/snapshot/configGeneration")
                .unwrap_or(&Value::Null),
            sys_hot_reload_lkg: daemons
                .pointer("/sysDaemon/snapshot/hotReloadLkg")
                .unwrap_or(&Value::Null),
            user_hot_reload_lkg: daemons
                .pointer("/userDaemon/snapshot/hotReloadLkg")
                .unwrap_or(&Value::Null),
        },
    })
    .unwrap_or(Value::Null)
}

/// Unified T0 redacted configuration slice reader supporting `target`, `domain`, `view`, and JSON `pointer`.
pub fn read_config_slice_payload(
    main_dir: &Path,
    out_dir: &Path,
    target_opt: Option<&str>,
    domain_opt: Option<&str>,
    pointer_opt: Option<&str>,
    view: ConfigReadView,
) -> Result<Value> {
    let (target, dom_opt, ptr) = resolve_target_and_domain(target_opt, domain_opt, pointer_opt)?;
    let (base_p, local_p) = resolve_target_paths_with_out(main_dir, out_dir, target);
    let mut doc = match view {
        ConfigReadView::Base => load_base_json(main_dir, target, &base_p)?,
        ConfigReadView::LocalOverlay => {
            if target.has_local_overlay() || target.is_overlay_only_target() {
                load_overlay_json(&local_p)?
            } else {
                load_base_json(main_dir, target, &base_p)?
            }
        }
        ConfigReadView::Effective => {
            load_effective_target_json(main_dir, target, &base_p, &local_p)?
        }
    };
    maint_core::redact_json_value(&mut doc);

    let eff_ptr = ptr.as_str();
    let slice = if eff_ptr.is_empty() || eff_ptr == "/" {
        doc
    } else {
        read_json_pointer_value(&doc, eff_ptr)
            .cloned()
            .ok_or_else(|| {
                MaintError::InvalidConfig(format!(
                    "JSON pointer `{eff_ptr}` not found in target `{}` ({})",
                    target.id(),
                    view.as_str()
                ))
            })?
    };

    let dom_id = dom_opt
        .map(|d| d.id())
        .unwrap_or_else(|| target.default_domain_id());
    let spec = dom_opt.map(domain_spec);

    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    struct ConfigSlicePayload<'a, S> {
        ok: bool,
        target: &'static str,
        domain: &'static str,
        domain_meta: Option<S>,
        view: &'static str,
        pointer: &'a str,
        base_path: String,
        local_overlay_path: String,
        value: Value,
    }

    Ok(maint_core::to_json_value(ConfigSlicePayload {
        ok: true,
        target: target.id(),
        domain: dom_id,
        domain_meta: spec,
        view: view.as_str(),
        pointer: if eff_ptr.is_empty() { "/" } else { eff_ptr },
        base_path: base_p.display().to_string(),
        local_overlay_path: local_p.display().to_string(),
        value: slice,
    })?)
}
