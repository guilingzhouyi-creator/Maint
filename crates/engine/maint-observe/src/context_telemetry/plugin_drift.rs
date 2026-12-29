use super::probes::expand_home_path;
use crate::json_extract::val_str;
use maint_core::config::ContextGovCfg;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct PluginRuleSize {
    pub plugin: String,
    pub bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct PluginDriftItem {
    pub id: String,
    #[serde(rename = "version", skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(rename = "autoUpdate", skip_serializing_if = "Option::is_none")]
    pub auto_update: Option<String>,
    #[serde(rename = "spillsCount")]
    pub spills_count: usize,
    #[serde(rename = "spillsBytes")]
    pub spills_bytes: u64,
    #[serde(rename = "eagerTools")]
    pub eager_tools: Vec<String>,
    #[serde(rename = "ruleBytes")]
    pub rule_bytes: u64,
    pub drifted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct MonitoredPluginsDrift {
    pub plugins: Vec<PluginDriftItem>,
    pub drifted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct GlobalContextAudit {
    #[serde(rename = "globalRulesBytes")]
    pub global_rules_bytes: u64,
    #[serde(rename = "globalRulesKb")]
    pub global_rules_kb: f64,
    #[serde(rename = "pluginRules")]
    pub plugin_rules: Vec<PluginRuleSize>,
    #[serde(rename = "totalGlobalRuleBytes")]
    pub total_global_rule_bytes: u64,
    #[serde(rename = "totalGlobalRuleKb")]
    pub total_global_rule_kb: f64,
    #[serde(rename = "disabledPlugins")]
    pub disabled_plugins: Vec<String>,
    #[serde(rename = "forbiddenPluginsEnabled")]
    pub forbidden_plugins_enabled: Vec<String>,
    #[serde(rename = "pluginDrift")]
    pub plugin_drift: MonitoredPluginsDrift,
}

fn plugin_file(root: &Path, relative: &str) -> Option<PathBuf> {
    // Configurations can travel between Windows and Unix. Interpret both
    // separators in one pass without probing alternative filenames.
    let mut file = root.to_path_buf();
    for part in relative.trim().split(['/', '\\']) {
        if matches!(part, "" | "..") || part.contains(':') {
            return None;
        }
        if part != "." {
            file.push(part);
        }
    }
    (file != root).then_some(file)
}

#[doc(hidden)]
pub fn check_monitored_plugins_drift(home: &Path, cg: &ContextGovCfg) -> MonitoredPluginsDrift {
    let read_eager = |mcp_path: &Path, server_key: &str| -> Vec<String> {
        let mut out = Vec::new();
        if let Ok(val) = maint_core::sync::read_json_no_bom::<Value>(mcp_path)
            && let Some(tools) = val
                .get("mcpServers")
                .and_then(|s| s.get(server_key))
                .and_then(|s| s.get("tools"))
                .and_then(Value::as_object)
        {
            for (k, v) in tools {
                let is_eager = v
                    .as_object()
                    .and_then(|m| m.get("eager"))
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                if v.is_object() && is_eager {
                    out.push(k.clone());
                }
            }
            out.sort();
        }
        out
    };

    let mut plugins = Vec::new();
    let mut any_drifted = false;

    for pl in &cg.monitored_plugins {
        if !pl.enabled || pl.dir.trim().is_empty() {
            continue;
        }
        let pdir = expand_home_path(&pl.dir, home);
        let mut drifted = false;
        let mut eager = Vec::new();
        if !pl.server_key.trim().is_empty() {
            if let Some(path) = plugin_file(&pdir, &pl.mcp_config_rel) {
                eager = read_eager(&path, pl.server_key.trim());
            } else {
                drifted = true;
            }
        }
        let mut rb = 0;
        if !pl.rules_rel.trim().is_empty() {
            if let Some(path) = plugin_file(&pdir, &pl.rules_rel) {
                rb = std::fs::metadata(path)
                    .ok()
                    .filter(|m| m.is_file())
                    .map_or(0, |m| m.len());
            } else {
                drifted = true;
            }
        }
        if pl.max_rule_bytes > 0 && rb > pl.max_rule_bytes {
            drifted = true;
        }
        if !pl.forbidden_eager_tools.is_empty()
            && eager
                .iter()
                .any(|t| pl.forbidden_eager_tools.iter().any(|f| f == t))
        {
            drifted = true;
        }
        let version = maint_core::sync::read_json_no_bom::<Value>(&pdir.join("plugin.json"))
            .ok()
            .and_then(|v| val_str(&v, "version"));
        let mut auto_update = None;
        let mut spills_count = 0usize;
        let mut spills_bytes = 0u64;
        if let Some(cache_root) = pdir
            .parent()
            .and_then(Path::parent)
            .and_then(Path::parent)
            .map(|root| root.join("cache").join(pl.id.trim()))
        {
            auto_update =
                maint_core::sync::read_json_no_bom::<Value>(&cache_root.join("config.json"))
                    .ok()
                    .and_then(|v| val_str(&v, "autoUpdate"));
            if let Ok(rd) = std::fs::read_dir(cache_root.join("spills")) {
                for ent in rd.flatten() {
                    let p = ent.path();
                    if p.is_file() {
                        spills_count += 1;
                        spills_bytes = spills_bytes
                            .saturating_add(ent.metadata().map(|m| m.len()).unwrap_or(0));
                    }
                }
            }
        }
        any_drifted |= drifted;
        plugins.push(PluginDriftItem {
            id: pl.id.clone(),
            version,
            auto_update,
            spills_count,
            spills_bytes,
            eager_tools: eager,
            rule_bytes: rb,
            drifted,
        });
    }

    MonitoredPluginsDrift {
        plugins,
        drifted: any_drifted,
    }
}
