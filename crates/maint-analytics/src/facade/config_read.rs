use maint_core::config::{merge_json_overlay, CatalogOverridesDoc, LoggingPolicy, NetworkConfig};
use maint_core::config_plane::{
    build_domain_inventory, domain_spec, global_config_plane_pool, ConfigDomainId,
};
use maint_core::pool::read_json_pointer_value;
use maint_core::sync::read_json_no_bom;
use maint_core::{HomePaths, MaintError, OutPaths, Policy, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

/// Consolidated 5-target configuration plane identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConfigTargetKind {
    Policy,
    Network,
    LoggingPolicy,
    CatalogOverrides,
    ThirdPartyExtensions,
}

impl ConfigTargetKind {
    pub const ALL: [Self; 5] = [
        Self::Policy,
        Self::Network,
        Self::LoggingPolicy,
        Self::CatalogOverrides,
        Self::ThirdPartyExtensions,
    ];

    #[must_use]
    pub fn id(self) -> &'static str {
        match self {
            Self::Policy => "policy",
            Self::Network => "network",
            Self::LoggingPolicy => "logging_policy",
            Self::CatalogOverrides => "catalog_overrides",
            Self::ThirdPartyExtensions => "third_party_extensions",
        }
    }

    #[must_use]
    pub fn has_local_overlay(self) -> bool {
        matches!(self, Self::Policy | Self::Network | Self::LoggingPolicy)
    }

    #[must_use]
    pub fn is_overlay_only_target(self) -> bool {
        matches!(self, Self::CatalogOverrides)
    }

    #[must_use]
    pub fn default_domain_id(self) -> &'static str {
        match self {
            Self::Policy => ConfigDomainId::CoreHost.id(),
            Self::Network => ConfigDomainId::Network.id(),
            Self::LoggingPolicy => ConfigDomainId::ObservabilityLogs.id(),
            Self::CatalogOverrides => ConfigDomainId::GovernanceSsot.id(),
            Self::ThirdPartyExtensions => ConfigDomainId::UserExtensions.id(),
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
            other => Err(MaintError::InvalidConfig(format!(
                "unknown config target `{other}` (expected policy|network|logging_policy|catalog_overrides|third_party_extensions)"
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
pub fn target_from_domain(domain: ConfigDomainId) -> ConfigTargetKind {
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
            if explicit != implied {
                return Err(MaintError::InvalidConfig(format!(
                    "domain `{}` maps to target `{}`, conflicting with explicit target `{}`",
                    d.id(),
                    implied.id(),
                    explicit.id()
                )));
            }
        }
        implied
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
    match target {
        ConfigTargetKind::Policy => (hp.policy(), hp.policy_local()),
        ConfigTargetKind::Network => (hp.network(), hp.network_local()),
        ConfigTargetKind::LoggingPolicy => (hp.logging_policy(), hp.logging_policy_local()),
        ConfigTargetKind::CatalogOverrides => (
            hp.config_dir().join("catalog-overrides.json"),
            hp.catalog_overrides_local(),
        ),
        ConfigTargetKind::ThirdPartyExtensions => {
            let p = OutPaths::new(out_dir).third_party_extensions();
            (p.clone(), p)
        }
    }
}

pub fn load_default_json(_main_dir: &Path, target: ConfigTargetKind) -> Result<Value> {
    let val = match target {
        ConfigTargetKind::Policy => serde_json::to_value(Policy::default())?,
        ConfigTargetKind::Network => serde_json::to_value(NetworkConfig::default())?,
        ConfigTargetKind::LoggingPolicy => serde_json::to_value(LoggingPolicy::default())?,
        ConfigTargetKind::CatalogOverrides => serde_json::to_value(CatalogOverridesDoc::default())?,
        ConfigTargetKind::ThirdPartyExtensions => {
            serde_json::to_value(maint_core::ThirdPartyExtensionsDoc::default())?
        }
    };
    Ok(val)
}

pub fn load_base_json(
    main_dir: &Path,
    target: ConfigTargetKind,
    base_path: &Path,
) -> Result<Value> {
    if target.has_local_overlay() && base_path.is_file() {
        return read_json_no_bom(base_path);
    }
    if target == ConfigTargetKind::ThirdPartyExtensions && base_path.is_file() {
        return read_json_no_bom(base_path);
    }
    load_default_json(main_dir, target)
}

pub fn load_overlay_json(local_path: &Path) -> Result<Value> {
    if local_path.is_file() {
        read_json_no_bom(local_path)
    } else {
        Ok(json!({}))
    }
}

pub fn load_effective_target_json(
    main_dir: &Path,
    target: ConfigTargetKind,
    base_p: &Path,
    local_p: &Path,
) -> Result<Value> {
    if target == ConfigTargetKind::CatalogOverrides {
        let ov_doc: CatalogOverridesDoc = if local_p.is_file() {
            read_json_no_bom(local_p)?
        } else {
            CatalogOverridesDoc::default()
        };
        let net_enabled = global_config_plane_pool()
            .snapshot_for(main_dir)
            .is_ok_and(|s| s.network.profile.enabled);
        return Ok(json!({
            "schema": ov_doc.schema,
            "updated": ov_doc.updated,
            "agentCatalog": ov_doc.apply_to_agent_catalog(),
            "governanceMatrix": ov_doc.apply_to_governance_matrix(),
            "elevationRegistry": ov_doc.apply_to_elevation_registry(net_enabled, main_dir),
        }));
    }
    let mut eff = load_base_json(main_dir, target, base_p)?;
    if target.has_local_overlay() {
        let ov = load_overlay_json(local_p)?;
        merge_json_overlay(&mut eff, ov);
    }
    Ok(eff)
}

/// Build unified 8-domain configuration plane inventory + daemon generations payload.
#[must_use]
pub fn build_config_domains_payload(main_dir: &Path, out_dir: &Path) -> Value {
    let domains = build_domain_inventory(main_dir, Some(out_dir));
    let plane_meta = global_config_plane_pool().snapshot_for(main_dir).ok();
    let daemons = maint_win32::build_daemon_status_payload(main_dir, out_dir);
    json!({
        "ok": true,
        "schemaVersion": "1.0",
        "maintHome": main_dir.display().to_string(),
        "outDir": out_dir.display().to_string(),
        "generations": plane_meta.as_ref().map(|s| s.generations),
        "loadedFromLkg": plane_meta.as_ref().is_some_and(|s| s.loaded_from_lkg),
        "lastError": plane_meta.as_ref().and_then(|s| s.last_error.clone()),
        "domainsCount": domains.len(),
        "domains": domains,
        "daemons": {
            "sysConfigGeneration": daemons.pointer("/sysDaemon/snapshot/configGeneration").cloned().unwrap_or(Value::Null),
            "userConfigGeneration": daemons.pointer("/userDaemon/snapshot/configGeneration").cloned().unwrap_or(Value::Null),
            "sysHotReloadLkg": daemons.pointer("/sysDaemon/snapshot/hotReloadLkg").cloned().unwrap_or(Value::Null),
            "userHotReloadLkg": daemons.pointer("/userDaemon/snapshot/hotReloadLkg").cloned().unwrap_or(Value::Null),
        }
    })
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

    Ok(json!({
        "ok": true,
        "target": target.id(),
        "domain": dom_id,
        "domainMeta": spec,
        "view": view.as_str(),
        "pointer": if eff_ptr.is_empty() { "/" } else { eff_ptr },
        "basePath": base_p.display().to_string(),
        "localOverlayPath": local_p.display().to_string(),
        "value": slice,
    }))
}
