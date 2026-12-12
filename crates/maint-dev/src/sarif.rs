use serde_json::{json, Value};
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
        if let Some(ref meta) = item.rule_meta {
            if rules_seen.insert(meta.id) {
                rules.push(json!({
                    "id": meta.id,
                    "name": meta.name,
                    "shortDescription": { "text": meta.short_description },
                    "help": { "text": meta.help_text },
                    "defaultConfiguration": { "level": item.level }
                }));
            }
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
    if !rules.is_empty() {
        if let Some(obj) = driver.as_object_mut() {
            obj.insert("rules".to_owned(), Value::Array(rules));
        }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sarif_builder_dedups_rules_and_clamps_line_numbers() {
        let meta = SarifRuleMeta {
            id: "MAINT001",
            name: "SampleRule",
            short_description: "Sample short",
            help_text: "Sample help",
        };
        let items = vec![
            SarifResultItem {
                rule_id: "MAINT001",
                level: "error",
                message: "first hit",
                file: "crates/maint-core/src/lib.rs",
                line: 0,
                rule_meta: Some(SarifRuleMeta { ..meta }),
            },
            SarifResultItem {
                rule_id: "MAINT001",
                level: "warning",
                message: "second hit",
                file: "crates/maint-ops/src/lib.rs",
                line: 42,
                rule_meta: Some(meta),
            },
        ];
        let val = build_sarif_2_1_0("maint-dev", "2.5.0", &items);
        assert_eq!(val["version"], "2.1.0");
        assert_eq!(
            val["runs"][0]["tool"]["driver"]["rules"]
                .as_array()
                .map(Vec::len),
            Some(1)
        );
        assert_eq!(
            val["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["region"]["startLine"],
            1
        );
        assert_eq!(
            val["runs"][0]["results"][1]["locations"][0]["physicalLocation"]["region"]["startLine"],
            42
        );
    }
}
