use serde_json::{Value, json};
use std::collections::BTreeSet;

/// Optional rule-level SARIF metadata descriptor (`driver.rules[]`).
pub struct SarifRuleMeta<'a> {
    pub id: &'a str,
    pub name: &'a str,
    pub short_description: &'a str,
    pub help_text: &'a str,
}

/// Single diagnostic result mapped into SARIF 2.1.0 `runs[0].results[]`.
pub struct SarifResultItem<'a> {
    pub rule_id: &'a str,
    pub level: &'a str,
    pub message: &'a str,
    pub file: &'a str,
    pub line: usize,
    pub rule_meta: Option<SarifRuleMeta<'a>>,
}

/// Canonical SARIF 2.1.0 builder shared by `maint-dev compat` and `maint-dev review`.
#[must_use]
pub fn build_sarif_2_1_0(
    tool_name: &str,
    tool_version: &str,
    items: &[SarifResultItem<'_>],
) -> Value {
    let mut rules_seen = BTreeSet::new();
    let mut rules = Vec::new();
    let mut results = Vec::new();

    for item in items {
        if let Some(ref meta) = item.rule_meta
            && rules_seen.insert(meta.id)
        {
            rules.push(json!({
                "id": meta.id,
                "name": meta.name,
                "shortDescription": { "text": meta.short_description },
                "help": { "text": meta.help_text },
                "defaultConfiguration": { "level": item.level }
            }));
        }
        results.push(json!({
            "ruleId": item.rule_id,
            "level": item.level,
            "message": { "text": item.message },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": item.file,
                        "uriBaseId": "%SRCROOT%"
                    },
                    "region": {
                        "startLine": item.line.max(1)
                    }
                }
            }]
        }));
    }

    let mut driver = json!({
        "name": tool_name,
        "version": tool_version,
        "informationUri": env!("CARGO_PKG_REPOSITORY"),
    });
    if !rules.is_empty()
        && let Some(obj) = driver.as_object_mut()
    {
        obj.insert("rules".to_owned(), Value::Array(rules));
    }

    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": driver
            },
            "results": results
        }]
    })
}
