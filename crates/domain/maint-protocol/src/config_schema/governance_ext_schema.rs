use super::cached_schema;
use serde_json::Value;
use std::sync::OnceLock;

/// Draft 2020-12 JSON Schema for `catalog-overrides.local.json` (`maint_core::config::CatalogOverridesDoc`).
#[must_use]
pub fn catalog_overrides_json_schema() -> Value {
    static SCHEMA: OnceLock<Value> = OnceLock::new();
    cached_schema(
        &SCHEMA,
        include_str!("../../assets/config_schema/catalog_overrides.json"),
    )
}

/// Draft 2020-12 JSON Schema for `third-party-extensions.json` (`maint_core::third_party::ThirdPartyExtensionsDoc`).
#[must_use]
pub fn third_party_extensions_json_schema() -> Value {
    static SCHEMA: OnceLock<Value> = OnceLock::new();
    cached_schema(
        &SCHEMA,
        include_str!("../../assets/config_schema/third_party_extensions.json"),
    )
}

/// Draft 2020-12 JSON Schema for `docs-contract.json` (`maint_core::config::DocsContractCfg`).
#[must_use]
pub fn docs_contract_json_schema() -> Value {
    static SCHEMA: OnceLock<Value> = OnceLock::new();
    cached_schema(
        &SCHEMA,
        include_str!("../../assets/config_schema/docs_contract.json"),
    )
}
