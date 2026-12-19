//! JSON Schema Draft 2020-12 definitions for all 8 Maint host configuration targets.

mod governance_ext_schema;
mod infra_schema;
mod policy_schema;

use serde_json::{Map, Value, json};

pub use governance_ext_schema::{
    catalog_overrides_json_schema, docs_contract_json_schema, third_party_extensions_json_schema,
};
pub use infra_schema::{integrations_json_schema, logging_policy_json_schema, network_json_schema};
pub use policy_schema::policy_json_schema;

pub(super) fn cached_schema(slot: &std::sync::OnceLock<Value>, raw: &'static str) -> Value {
    slot.get_or_init(|| maint_core::from_json_bytes(raw.as_bytes()).unwrap_or(Value::Null))
        .clone()
}

/// Canonical JSON Schema Draft 2020-12 dialect URI.
pub const JSON_SCHEMA_DRAFT_2020_12: &str = "https://json-schema.org/draft/2020-12/schema";

/// Canonical list of all 8 supported configuration schema targets.
pub const CONFIG_SCHEMA_TARGETS: [&str; 8] = [
    "policy",
    "network",
    "logging_policy",
    "catalog_overrides",
    "third_party_extensions",
    "governance_profile",
    "docs_contract",
    "integrations",
];

/// Return the Draft 2020-12 JSON Schema for a canonical configuration target name.
#[must_use]
pub fn config_target_json_schema(target: &str) -> Option<Value> {
    match target.trim() {
        "policy" => Some(policy_json_schema()),
        "network" => Some(network_json_schema()),
        "logging_policy" => Some(logging_policy_json_schema()),
        "catalog_overrides" => Some(catalog_overrides_json_schema()),
        "third_party_extensions" => Some(third_party_extensions_json_schema()),
        "governance_profile" => Some(crate::governance_config::governance_profile_json_schema()),
        "docs_contract" => Some(docs_contract_json_schema()),
        "integrations" => Some(integrations_json_schema()),
        _ => None,
    }
}

/// Return a deterministic JSON map containing Draft 2020-12 schemas for all 8 configuration targets.
#[must_use]
pub fn all_config_target_schemas() -> Value {
    let mut map = Map::with_capacity(CONFIG_SCHEMA_TARGETS.len());
    for target in CONFIG_SCHEMA_TARGETS {
        if let Some(schema) = config_target_json_schema(target) {
            map.insert(target.to_owned(), schema);
        }
    }
    json!({
        "ok": true,
        "schemaDialect": JSON_SCHEMA_DRAFT_2020_12,
        "targets": CONFIG_SCHEMA_TARGETS,
        "schemas": Value::Object(map),
    })
}
