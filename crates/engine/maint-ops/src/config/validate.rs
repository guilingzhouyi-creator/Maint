use super::targets::{ConfigTargetKind, IntegrationsCfg};
use maint_core::config::{CatalogOverridesDoc, DocsContractCfg, LoggingPolicy, NetworkConfig};
use maint_core::config_plane::global_config_plane_pool;
use maint_core::json_val::from_json_value;
use maint_core::third_party::{ThirdPartyExtensionsDoc, validate_third_party_doc};
use maint_core::{MaintError, Policy, Result, is_shallow_system_root};
use maint_governance::{GovernancePolicyCompiler, SecurityGovernanceProfile};
use serde_json::Value;
use std::collections::BTreeSet;
use std::path::Path;

pub fn validate_merged_target(
    main_dir: &Path,
    target: ConfigTargetKind,
    merged: &Value,
    prev_effective: &Value,
) -> Result<()> {
    match target {
        ConfigTargetKind::Policy => validate_policy_value(merged, prev_effective)?,
        ConfigTargetKind::Network => validate_network_value(merged)?,
        ConfigTargetKind::LoggingPolicy => validate_logging_value(merged)?,
        ConfigTargetKind::CatalogOverrides => validate_catalog_overrides_value(main_dir, merged)?,
        ConfigTargetKind::ThirdPartyExtensions => {
            let next: ThirdPartyExtensionsDoc = from_json_value(merged.clone())?;
            validate_third_party_doc(&next)?;
        }
        ConfigTargetKind::GovernanceProfile => {
            let next: SecurityGovernanceProfile = from_json_value(merged.clone())?;
            if let Err(violations) = GovernancePolicyCompiler::compile(&next, 1) {
                let first = violations
                    .first()
                    .map(|v| format!("{}: {}", v.pointer, v.message))
                    .unwrap_or_else(|| "governance-profile validation failed".to_owned());
                return Err(MaintError::InvalidConfig(first));
            }
        }
        ConfigTargetKind::DocsContract => {
            let next: DocsContractCfg = from_json_value(merged.clone())?;
            if next.schema == 0 {
                return Err(MaintError::InvalidConfig(
                    "docs-contract.json schema must be >= 1".to_owned(),
                ));
            }
            for (k, &v) in &next.line_budgets {
                if k.trim().is_empty() || v == 0 {
                    return Err(MaintError::InvalidConfig(format!(
                        "docs-contract.json lineBudgets entry `{k}` must have non-empty key and positive budget"
                    )));
                }
            }
        }
        ConfigTargetKind::Integrations => validate_integrations_value(merged)?,
    }
    Ok(())
}

fn validate_policy_value(merged: &Value, prev_effective: &Value) -> Result<()> {
    let next: Policy = from_json_value(merged.clone())?;
    next.validate()?;
    next.require_mutation_safelist()?;
    if let Ok(prev) = from_json_value::<Policy>(prev_effective.clone()) {
        let next_lower: BTreeSet<String> = next
            .protected_prefixes
            .iter()
            .map(|p| p.trim().to_ascii_lowercase())
            .collect();
        for critical in &prev.protected_prefixes {
            let norm = critical.trim().to_ascii_lowercase();
            if (norm.contains("windows")
                || norm.contains("program files")
                || norm.contains("maintenance"))
                && !next_lower.contains(&norm)
            {
                return Err(MaintError::ProtectedPath {
                    path: format!(
                        "protected_prefixes:{critical} (cannot remove via MCP/CLI config override)"
                    ),
                });
            }
        }
    }
    for root in &next.code_roots {
        if is_shallow_system_root(Path::new(root)) {
            return Err(MaintError::ProtectedPath {
                path: format!("code_roots:{root} (disallowed shallow/system root)"),
            });
        }
    }
    let c_rep = maint_core::config_plane::validate_policy_contract(&next);
    if !c_rep.ok {
        let first = c_rep
            .violations
            .iter()
            .find(|v| v.severity == "ERROR")
            .map(|v| format!("{}: {}", v.pointer, v.message))
            .unwrap_or_else(|| "policy contract validation failed".to_owned());
        return Err(MaintError::InvalidConfig(first));
    }
    Ok(())
}

fn validate_network_value(merged: &Value) -> Result<()> {
    let next: NetworkConfig = from_json_value(merged.clone())?;
    next.validate()?;
    let c_rep = maint_core::config_plane::validate_network_contract(&next);
    if !c_rep.ok {
        let first = c_rep
            .violations
            .iter()
            .find(|v| v.severity == "ERROR")
            .map(|v| format!("{}: {}", v.pointer, v.message))
            .unwrap_or_else(|| "network contract validation failed".to_owned());
        return Err(MaintError::InvalidConfig(first));
    }
    let mut seen_ports = BTreeSet::new();
    for (name, role) in &next.ports.roles {
        if role.port > 0 && !seen_ports.insert(role.port) {
            return Err(MaintError::InvalidConfig(format!(
                "duplicate static port {} on ports.roles.{name}",
                role.port
            )));
        }
    }
    for tmpl in [&next.doh.template, &next.doh.ipv6_template] {
        if !tmpl.trim().is_empty() && !tmpl.trim_start().starts_with("https://") {
            return Err(MaintError::InvalidConfig(format!(
                "network.doh DoH template must start with `https://` (got `{tmpl}`)"
            )));
        }
    }
    for ep in &next.doh.rotation.sets {
        if !ep.template.trim().is_empty() && !ep.template.trim_start().starts_with("https://") {
            return Err(MaintError::InvalidConfig(format!(
                "network.doh.rotation.sets `{}` template must start with `https://` (got `{}`)",
                ep.server, ep.template
            )));
        }
    }
    let mut stack_ids = BTreeSet::new();
    for spec in &next.stacks.stacks {
        let id_l = spec.id.trim().to_ascii_lowercase();
        if !stack_ids.insert(id_l) {
            return Err(MaintError::InvalidConfig(format!(
                "duplicate network.stacks.stacks[].id `{}`",
                spec.id
            )));
        }
    }
    Ok(())
}

fn validate_logging_value(merged: &Value) -> Result<()> {
    let next: LoggingPolicy = from_json_value(merged.clone())?;
    next.validate()?;
    let c_rep = maint_core::config_plane::validate_observability_contract(&next);
    if !c_rep.ok {
        let first = c_rep
            .violations
            .iter()
            .find(|v| v.severity == "ERROR")
            .map(|v| format!("{}: {}", v.pointer, v.message))
            .unwrap_or_else(|| "observability contract validation failed".to_owned());
        return Err(MaintError::InvalidConfig(first));
    }
    Ok(())
}

fn validate_catalog_overrides_value(main_dir: &Path, merged: &Value) -> Result<()> {
    let next: CatalogOverridesDoc = from_json_value(merged.clone())?;
    let c_rep = maint_core::config_plane::validate_catalog_overrides_contract(&next);
    if !c_rep.ok {
        let first = c_rep
            .violations
            .iter()
            .find(|v| v.severity == "ERROR")
            .map(|v| format!("{}: {}", v.pointer, v.message))
            .unwrap_or_else(|| "catalog-overrides contract validation failed".to_owned());
        return Err(MaintError::InvalidConfig(first));
    }
    if let Some(ref gm) = next.governance_matrix {
        let bind_errs = maint_protocol::validate_declarative_rule_bindings(&gm.declarative_rules);
        if let Some(first) = bind_errs.first() {
            return Err(MaintError::InvalidConfig(first.clone()));
        }
    }
    let eff_cat = next.apply_to_agent_catalog();
    for ad in &eff_cat.adapters {
        if ad.id.trim().is_empty() {
            return Err(MaintError::InvalidConfig(
                "agentCatalog.adapters[].id must not be empty".to_owned(),
            ));
        }
        for rr in &ad.reclaim_rules {
            if rr.id.trim().is_empty() {
                return Err(MaintError::InvalidConfig(format!(
                    "agentCatalog.adapters[{}].reclaim_rules[].id must not be empty",
                    ad.id
                )));
            }
        }
    }
    let eff_gov = next.apply_to_governance_matrix();
    let min_constraints = maint_core::config::governance_cfg::GovernanceMatrix::default_baseline()
        .constraints
        .len();
    if eff_gov.constraints.len() < min_constraints {
        return Err(MaintError::InvalidConfig(format!(
            "governanceMatrix must retain at least {min_constraints} baseline constraints (got {})",
            eff_gov.constraints.len()
        )));
    }
    let net_enabled = global_config_plane_pool()
        .snapshot_for(main_dir)
        .is_ok_and(|s| s.network.profile.enabled);
    let _ = next.apply_to_elevation_registry(net_enabled, main_dir);
    Ok(())
}

fn validate_integrations_value(merged: &Value) -> Result<()> {
    let next: IntegrationsCfg = from_json_value(merged.clone())?;
    if next.schema != 1 {
        return Err(MaintError::InvalidConfig(format!(
            "integrations.json schema must equal 1 (got {})",
            next.schema
        )));
    }
    for wh in &next.webhooks {
        if wh.id.trim().is_empty() || wh.url.trim().is_empty() {
            return Err(MaintError::InvalidConfig(
                "integrations.webhooks[] requires non-empty `id` and `url`".to_owned(),
            ));
        }
        if wh.enabled && !wh.url.trim_start().starts_with("https://") {
            return Err(MaintError::InvalidConfig(format!(
                "enabled webhook `{}` must use https:// URL",
                wh.id
            )));
        }
    }
    for otlp in &next.otlp_endpoints {
        if otlp.id.trim().is_empty() || otlp.url.trim().is_empty() {
            return Err(MaintError::InvalidConfig(
                "integrations.otlpEndpoints[] requires non-empty `id` and `url`".to_owned(),
            ));
        }
    }
    for srv in &next.mcp_servers {
        if srv.id.trim().is_empty() || srv.endpoint.trim().is_empty() {
            return Err(MaintError::InvalidConfig(
                "integrations.mcpServers[] requires non-empty `id` and `endpoint`".to_owned(),
            ));
        }
        if !srv.transport.is_empty() && !matches!(srv.transport.as_str(), "http" | "stdio" | "ipc")
        {
            return Err(MaintError::InvalidConfig(format!(
                "integrations.mcpServers[{}].transport `{}` must be http|stdio|ipc",
                srv.id, srv.transport
            )));
        }
    }
    for src in &next.external_sources {
        if src.id.trim().is_empty() || src.path.trim().is_empty() {
            return Err(MaintError::InvalidConfig(
                "integrations.externalSources[] requires non-empty `id` and `path`".to_owned(),
            ));
        }
    }
    Ok(())
}
