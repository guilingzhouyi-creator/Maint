use crate::charts::{round_n, val_f64, val_i64, val_str};
use maint_core::config::{expand_env_vars, AgentAdapterSpec, ContextGovCfg};
use regex::Regex;
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

pub const CONTEXT_SCHEMA_VERSION: u32 = 4;

pub(super) fn expand_home_path(raw: &str, home: &Path) -> PathBuf {
    let expanded = expand_env_vars(raw);
    if let Some(rest) = expanded
        .strip_prefix("~/")
        .or_else(|| expanded.strip_prefix(r"~\"))
    {
        return home.join(rest);
    }
    if expanded == "~" {
        return home.to_path_buf();
    }
    PathBuf::from(expanded)
}

pub(super) struct CtxRegexes {
    pub(super) ws_skill: Regex,
    pub(super) frontmatter: Regex,
    pub(super) yaml_key: Regex,
}

pub(super) fn ctx_rxs() -> &'static CtxRegexes {
    static RX: OnceLock<CtxRegexes> = OnceLock::new();
    #[allow(clippy::expect_used)]
    RX.get_or_init(|| CtxRegexes {
        ws_skill: Regex::new(r"(?i)\.agents[/\\]+skills[/\\]+([a-z0-9-]+)[/\\]+SKILL\.md")
            .expect("static regex"),
        frontmatter: Regex::new(r"(?s)^---\r?\n(.*?)\r?\n---").expect("static regex"),
        yaml_key: Regex::new(r"^[A-Za-z_][\w-]*:").expect("static regex"),
    })
}

pub(super) fn extract_frontmatter_desc_len(skill_md: &Path) -> usize {
    let Ok(raw) = std::fs::read_to_string(skill_md) else {
        return 0;
    };
    let rx = ctx_rxs();
    let Some(caps) = rx.frontmatter.captures(&raw) else {
        return 0;
    };
    let lines: Vec<&str> = caps[1].lines().collect();
    let Some(start) = lines.iter().position(|ln| ln.starts_with("description:")) else {
        return 0;
    };
    let first = lines[start]["description:".len()..].trim();
    let mut parts: Vec<&str> = if first.is_empty() || matches!(first, ">-" | ">" | "|-" | "|") {
        Vec::new()
    } else {
        vec![first]
    };
    for &ln in &lines[start + 1..] {
        if rx.yaml_key.is_match(ln) {
            break;
        }
        parts.push(ln.trim());
    }
    parts.join(" ").trim().chars().count()
}

pub(super) fn dir_files_size(root: &Path) -> u64 {
    maint_win32::filesystem_ntfs::get_dir_stats_fast(root, false).logical_bytes
}

#[derive(Debug, Clone, Serialize)]
pub struct PluginRuleSize {
    pub plugin: String,
    pub bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct AgyFastDrift {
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
    #[serde(rename = "devmemEagerTools")]
    pub devmem_eager_tools: Vec<String>,
    #[serde(rename = "devmemRuleBytes")]
    pub devmem_rule_bytes: u64,
    pub drifted: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct GlobalContextAudit {
    #[serde(rename = "geminiMdBytes")]
    pub gemini_md_bytes: u64,
    #[serde(rename = "geminiMdKb")]
    pub gemini_md_kb: f64,
    #[serde(rename = "pluginRules")]
    pub plugin_rules: Vec<PluginRuleSize>,
    #[serde(rename = "totalGlobalRuleBytes")]
    pub total_global_rule_bytes: u64,
    #[serde(rename = "totalGlobalRuleKb")]
    pub total_global_rule_kb: f64,
    #[serde(rename = "disabledPlugins")]
    pub disabled_plugins: Vec<String>,
    #[serde(rename = "superpowersEnabled")]
    pub superpowers_enabled: bool,
    #[serde(rename = "agyFastDrift")]
    pub agy_fast_drift: AgyFastDrift,
}

pub(super) fn check_monitored_plugins_drift(home: &Path, cg: &ContextGovCfg) -> AgyFastDrift {
    let read_eager = |mcp_path: &Path, server_key: &str| -> Vec<String> {
        let mut out = Vec::new();
        if let Ok(val) = maint_core::sync::read_json_no_bom::<Value>(mcp_path) {
            if let Some(tools) = val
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
        }
        out
    };

    let mut version = None;
    let mut auto_update = None;
    let mut spills_count = 0usize;
    let mut spills_bytes = 0u64;
    let mut eager_tools = Vec::new();
    let mut rule_bytes = 0u64;
    let mut devmem_eager_tools = Vec::new();
    let mut devmem_rule_bytes = 0u64;
    let mut drifted = false;

    for (idx, pl) in cg.monitored_plugins.iter().enumerate() {
        if !pl.enabled || pl.dir.trim().is_empty() {
            continue;
        }
        let pdir = expand_home_path(&pl.dir, home);
        let eager = if !pl.server_key.trim().is_empty() {
            read_eager(&pdir.join(pl.mcp_config_rel.trim()), pl.server_key.trim())
        } else {
            Vec::new()
        };
        let rb = if pl.rules_rel.trim().is_empty() {
            0
        } else {
            std::fs::metadata(pdir.join(pl.rules_rel.trim()))
                .map(|m| m.len())
                .unwrap_or(0)
        };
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
        if idx == 0 {
            version = maint_core::sync::read_json_no_bom::<Value>(&pdir.join("plugin.json"))
                .ok()
                .and_then(|v| val_str(&v, "version"));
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
            eager_tools = eager;
            rule_bytes = rb;
        } else if idx == 1 {
            devmem_eager_tools = eager;
            devmem_rule_bytes = rb;
        }
    }

    AgyFastDrift {
        version,
        auto_update,
        spills_count,
        spills_bytes,
        eager_tools,
        rule_bytes,
        devmem_eager_tools,
        devmem_rule_bytes,
        drifted,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use maint_core::config::MonitoredPluginSpec;

    #[test]
    fn check_monitored_plugins_drift_honors_config_budgets() {
        let Ok(td) = tempfile::tempdir() else { return };
        let cfg = td.path();
        let af = cfg.join("plugins").join("fast-plugin");
        let af_rules = af.join("rules");
        let dm = cfg.join("plugins").join("mem-plugin");
        let dm_rules = dm.join("rules");
        assert!(std::fs::create_dir_all(&af_rules).is_ok());
        assert!(std::fs::create_dir_all(&dm_rules).is_ok());

        let af_mcp = serde_json::json!({
            "mcpServers": {
                "fast": {
                    "tools": {
                        "batch_search": { "eager": true },
                        "apply_edits": { "eager": true },
                        "run_checks": { "eager": true }
                    }
                }
            }
        });
        assert!(std::fs::write(af.join("mcp_config.json"), af_mcp.to_string()).is_ok());
        assert!(std::fs::write(af.join("plugin.json"), r#"{"version":"0.3.3"}"#).is_ok());
        assert!(std::fs::write(af_rules.join("AGENTS.md"), "x".repeat(6236)).is_ok());

        let dm_mcp = serde_json::json!({
            "mcpServers": {
                "mem": {
                    "tools": {
                        "mem_recall": { "eager": true },
                        "mem_stats": { "eager": false }
                    }
                }
            }
        });
        assert!(std::fs::write(dm.join("mcp_config.json"), dm_mcp.to_string()).is_ok());
        assert!(std::fs::write(dm_rules.join("AGENTS.md"), "y".repeat(1237)).is_ok());

        let cg = ContextGovCfg {
            enabled: Some(true),
            config_dir: cfg.display().to_string(),
            monitored_plugins: vec![
                MonitoredPluginSpec {
                    id: "fast-plugin".to_owned(),
                    dir: af.display().to_string(),
                    server_key: "fast".to_owned(),
                    max_rule_bytes: 6500,
                    ..Default::default()
                },
                MonitoredPluginSpec {
                    id: "mem-plugin".to_owned(),
                    dir: dm.display().to_string(),
                    server_key: "mem".to_owned(),
                    max_rule_bytes: 1600,
                    forbidden_eager_tools: vec!["mem_stats".to_owned()],
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        let res = check_monitored_plugins_drift(cfg, &cg);
        assert!(!res.drifted);
        assert_eq!(res.version.as_deref(), Some("0.3.3"));
        assert_eq!(res.rule_bytes, 6236);
    }
}

#[must_use]
pub fn audit_global_context(home: &Path) -> GlobalContextAudit {
    audit_global_context_with_cfg(home, &ContextGovCfg::default())
}

#[must_use]
pub fn audit_global_context_with_cfg(home: &Path, cg: &ContextGovCfg) -> GlobalContextAudit {
    let active = cg
        .enabled
        .unwrap_or(!cg.config_dir.trim().is_empty() || !cg.monitored_plugins.is_empty());
    if !active || cg.config_dir.trim().is_empty() {
        return GlobalContextAudit {
            gemini_md_bytes: 0,
            gemini_md_kb: 0.0,
            plugin_rules: Vec::new(),
            total_global_rule_bytes: 0,
            total_global_rule_kb: 0.0,
            disabled_plugins: Vec::new(),
            superpowers_enabled: false,
            agy_fast_drift: check_monitored_plugins_drift(home, cg),
        };
    }
    let cfg_dir = expand_home_path(cg.config_dir.trim(), home);
    let gemini_md = cfg_dir.join("GEMINI.md");
    let gemini_bytes = std::fs::metadata(&gemini_md).map(|m| m.len()).unwrap_or(0);

    let mut disabled_set: BTreeSet<String> = BTreeSet::new();
    let cfg_json = cfg_dir.join("config.json");
    if let Ok(data) = maint_core::sync::read_json_no_bom::<Value>(&cfg_json) {
        if let Some(plugins) = data.get("plugins").and_then(Value::as_object) {
            for (name, meta) in plugins {
                if meta.get("enabled").and_then(Value::as_bool) == Some(false) {
                    disabled_set.insert(name.clone());
                }
            }
        }
    }

    let mut plugin_rules = Vec::new();
    let plugins_dir = cfg_dir.join("plugins");
    if let Ok(rd) = std::fs::read_dir(&plugins_dir) {
        let mut pdirs: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();
        pdirs.sort();
        for pdir in pdirs {
            let pname = pdir
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_owned();
            if disabled_set.contains(&pname) {
                continue;
            }
            let mut rb = 0u64;
            for cand in [
                pdir.join("rules").join("AGENTS.md"),
                pdir.join("AGENTS.md"),
                pdir.join("GEMINI.md"),
            ] {
                if cand.is_file() {
                    rb = rb.saturating_add(std::fs::metadata(&cand).map(|m| m.len()).unwrap_or(0));
                }
            }
            if rb > 0 {
                plugin_rules.push(PluginRuleSize {
                    plugin: pname,
                    bytes: rb,
                });
            }
        }
    }

    let total_bytes = gemini_bytes + plugin_rules.iter().map(|r| r.bytes).sum::<u64>();
    let superpowers_enabled =
        !disabled_set.contains("superpowers") && plugins_dir.join("superpowers").is_dir();

    GlobalContextAudit {
        gemini_md_bytes: gemini_bytes,
        gemini_md_kb: round_n(gemini_bytes as f64 / 1024.0, 2),
        plugin_rules,
        total_global_rule_bytes: total_bytes,
        total_global_rule_kb: round_n(total_bytes as f64 / 1024.0, 2),
        disabled_plugins: disabled_set.into_iter().collect(),
        superpowers_enabled,
        agy_fast_drift: check_monitored_plugins_drift(home, cg),
    }
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct BiliSavedStats {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub folds: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requests: Option<i64>,
    #[serde(rename = "savedChars", skip_serializing_if = "Option::is_none")]
    pub saved_chars: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usd: Option<f64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MagpieMcpAudit {
    #[serde(rename = "biliSaved")]
    pub bili_saved: BiliSavedStats,
    #[serde(rename = "mcpSchemaDirCount")]
    pub mcp_schema_dir_count: usize,
    #[serde(rename = "mcpSchemaBytes")]
    pub mcp_schema_bytes: u64,
    #[serde(rename = "staleMcpDirs")]
    pub stale_mcp_dirs: Vec<String>,
}

#[must_use]
pub fn audit_magpie_and_mcp(home: &Path) -> MagpieMcpAudit {
    audit_magpie_and_mcp_with_cfg(home, &ContextGovCfg::default(), &[])
}

#[must_use]
pub fn audit_magpie_and_mcp_with_cfg(
    home: &Path,
    cg: &ContextGovCfg,
    adapters: &[AgentAdapterSpec],
) -> MagpieMcpAudit {
    let mut bili_saved = BiliSavedStats::default();
    if !cg.mcp_registry_dir.trim().is_empty() {
        let bili_p = expand_home_path(cg.mcp_registry_dir.trim(), home).join("bili-saved.json");
        if let Ok(b) = maint_core::sync::read_json_no_bom::<Value>(&bili_p) {
            let gross = val_i64(&b, "gross").unwrap_or(0);
            let net = val_i64(&b, "net").unwrap_or(0);
            bili_saved = BiliSavedStats {
                folds: Some(val_i64(&b, "folds").unwrap_or(0)),
                requests: Some(val_i64(&b, "requests").unwrap_or(0)),
                saved_chars: Some((gross - net).max(0)),
                usd: Some(val_f64(&b, "usd").unwrap_or(0.0)),
            };
        }
    }

    let active_cfg = cg
        .enabled
        .unwrap_or(!cg.config_dir.trim().is_empty() || !cg.expected_mcp_servers.is_empty());
    if !active_cfg {
        return MagpieMcpAudit {
            bili_saved,
            mcp_schema_dir_count: 0,
            mcp_schema_bytes: 0,
            stale_mcp_dirs: Vec::new(),
        };
    }

    let mut active_mcp: BTreeSet<String> = cg
        .expected_mcp_servers
        .iter()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();
    let cfg_dir =
        (!cg.config_dir.trim().is_empty()).then(|| expand_home_path(cg.config_dir.trim(), home));
    let mut disabled_plugins: BTreeSet<String> = BTreeSet::new();
    if let Some(ref cdir) = cfg_dir {
        if let Ok(v) = maint_core::sync::read_json_no_bom::<Value>(&cdir.join("config.json")) {
            if let Some(pls) = v.get("plugins").and_then(Value::as_object) {
                for (pname, meta) in pls {
                    if meta.get("enabled").and_then(Value::as_bool) == Some(false) {
                        disabled_plugins.insert(pname.clone());
                    }
                }
            }
        }
        if let Ok(v) = maint_core::sync::read_json_no_bom::<Value>(&cdir.join("mcp_config.json")) {
            if let Some(srvs) = v.get("mcpServers").and_then(Value::as_object) {
                for k in srvs.keys() {
                    active_mcp.insert(k.clone());
                }
            }
        }
    }
    if active_mcp.contains("magpie") {
        for bundled in [
            "fetch",
            "magpie-artifacts",
            "magpie-memory",
            "magpie-plugin",
            "sequential-thinking",
            "time",
        ] {
            active_mcp.insert(bundled.to_owned());
        }
    }
    if let Some(ref cdir) = cfg_dir {
        if let Ok(rd) = std::fs::read_dir(cdir.join("plugins")) {
            for ent in rd.flatten() {
                let pdir = ent.path();
                if !pdir.is_dir() {
                    continue;
                }
                let pname = ent.file_name().to_string_lossy().into_owned();
                if disabled_plugins.contains(&pname) {
                    continue;
                }
                if let Ok(v) =
                    maint_core::sync::read_json_no_bom::<Value>(&pdir.join("mcp_config.json"))
                {
                    if let Some(srvs) = v.get("mcpServers").and_then(Value::as_object) {
                        for sk in srvs.keys() {
                            active_mcp.insert(format!("{pname}_{sk}"));
                        }
                    }
                }
            }
        }
    }

    let mut stale_dirs = Vec::new();
    let mut total_mcp_bytes = 0u64;
    let mut dir_cnt = 0usize;
    for ad in adapters {
        if !ad.enabled || !ad.kind.eq_ignore_ascii_case("antigravity") {
            continue;
        }
        for raw_sp in &ad.store_paths {
            let mcp_dir = expand_home_path(raw_sp.trim(), home).join("mcp");
            if let Ok(rd) = std::fs::read_dir(&mcp_dir) {
                let mut dirs: Vec<PathBuf> = rd
                    .flatten()
                    .map(|e| e.path())
                    .filter(|p| p.is_dir())
                    .collect();
                dirs.sort();
                dir_cnt += dirs.len();
                for d in dirs {
                    total_mcp_bytes = total_mcp_bytes.saturating_add(dir_files_size(&d));
                    let name = d
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("")
                        .to_owned();
                    if !active_mcp.contains(&name) {
                        stale_dirs.push(name);
                    }
                }
            }
        }
    }
    MagpieMcpAudit {
        bili_saved,
        mcp_schema_dir_count: dir_cnt,
        mcp_schema_bytes: total_mcp_bytes,
        stale_mcp_dirs: stale_dirs,
    }
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct SystemSyncAudit {
    #[serde(rename = "autogcPresent")]
    pub autogc_present: bool,
    #[serde(rename = "auditPresent")]
    pub audit_present: bool,
    #[serde(rename = "autogcAt", skip_serializing_if = "Option::is_none")]
    pub autogc_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub watermark: Option<String>,
    #[serde(rename = "cFreeGb", skip_serializing_if = "Option::is_none")]
    pub c_free_gb: Option<f64>,
    #[serde(rename = "rFreeGb", skip_serializing_if = "Option::is_none")]
    pub r_free_gb: Option<f64>,
    #[serde(rename = "safeNowGb", skip_serializing_if = "Option::is_none")]
    pub safe_now_gb: Option<f64>,
    #[serde(rename = "safeNowIds", default)]
    pub safe_now_ids: Vec<String>,
    #[serde(rename = "reclaimableGb", skip_serializing_if = "Option::is_none")]
    pub reclaimable_gb: Option<f64>,
    #[serde(rename = "dormantCount", skip_serializing_if = "Option::is_none")]
    pub dormant_count: Option<i64>,
    #[serde(rename = "auditAt", skip_serializing_if = "Option::is_none")]
    pub audit_at: Option<String>,
    #[serde(rename = "auditScope", skip_serializing_if = "Option::is_none")]
    pub audit_scope: Option<String>,
    #[serde(rename = "auditVerdict", skip_serializing_if = "Option::is_none")]
    pub audit_verdict: Option<String>,
    #[serde(
        rename = "auditConstraintsPass",
        skip_serializing_if = "Option::is_none"
    )]
    pub audit_constraints_pass: Option<i64>,
    #[serde(
        rename = "auditConstraintsTot",
        skip_serializing_if = "Option::is_none"
    )]
    pub audit_constraints_tot: Option<i64>,
    #[serde(rename = "auditWarnErr24h", skip_serializing_if = "Option::is_none")]
    pub audit_warn_err_24h: Option<i64>,
    #[serde(rename = "auditIncidents", skip_serializing_if = "Option::is_none")]
    pub audit_incidents: Option<i64>,
}

#[must_use]
pub fn audit_system_and_gc_state(out_dir: &Path) -> SystemSyncAudit {
    let rep_dir = out_dir.join("reports");
    let ag_p = rep_dir.join("autogc-latest.json");
    let au_p = rep_dir.join("audit-latest.json");
    let mut info = SystemSyncAudit {
        autogc_present: ag_p.is_file(),
        audit_present: au_p.is_file(),
        ..Default::default()
    };
    if let Ok(ag) = maint_core::sync::read_json_no_bom::<Value>(&ag_p) {
        info.autogc_at = val_str(&ag, "generatedAt");
        info.watermark = val_str(&ag, "watermark");
        if let Some(drv) = ag.get("drives") {
            info.c_free_gb = val_f64(drv, "cFreeGb");
            info.r_free_gb = val_f64(drv, "rFreeGb");
        }
        if let Some(tri) = ag.get("triage") {
            info.safe_now_gb = val_f64(tri, "safeNowGb");
            info.safe_now_ids = crate::charts::val_str_arr(tri, "safeNowIds");
        }
        if let Some(sum) = ag.get("summary") {
            info.reclaimable_gb = val_f64(sum, "reclaimableGb");
            info.dormant_count = val_i64(sum, "dormantCount");
        }
    }
    if let Ok(au) = maint_core::sync::read_json_no_bom::<Value>(&au_p) {
        info.audit_at = val_str(&au, "generatedAt");
        info.audit_scope = val_str(&au, "scope");
        if let Some(tri) = au.get("triage") {
            info.audit_verdict = val_str(tri, "verdict");
            info.audit_constraints_pass = val_i64(tri, "constraintsPass");
            info.audit_constraints_tot = val_i64(tri, "constraintsTot");
        }
        if let Some(lh) = au.get("logsHealth") {
            info.audit_warn_err_24h = Some(val_i64(lh, "warnError24h").unwrap_or(0));
            info.audit_incidents = Some(val_i64(lh, "incidentBundles").unwrap_or(0));
        }
    }
    info
}

#[derive(Debug, Clone, Serialize)]
pub struct WorkspaceSkillItem {
    pub name: String,
    #[serde(rename = "mdBytes")]
    pub md_bytes: u64,
    #[serde(rename = "descChars")]
    pub desc_chars: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct DupPluginEntry {
    pub plugin: String,
    #[serde(rename = "dupRules")]
    pub dup_rules: bool,
    #[serde(rename = "dupSkills")]
    pub dup_skills: bool,
}

#[derive(Debug, Clone)]
pub struct WorkspaceContextFull {
    pub exists: bool,
    pub path: String,
    pub agents_md_bytes: u64,
    pub agents_md_kb: f64,
    pub skills_count: usize,
    pub skills_md_bytes: u64,
    pub skills_frontmatter_chars: usize,
    pub skills: Vec<WorkspaceSkillItem>,
    pub subagent_presets_count: usize,
    pub subagent_presets: Vec<String>,
    pub subagent_md_bytes: u64,
    pub duplicate_runtime_plugins: Vec<DupPluginEntry>,
    pub mcp_servers: Vec<String>,
}

#[must_use]
pub fn audit_workspace_context(ws_root: &Path) -> WorkspaceContextFull {
    let path_str = ws_root.display().to_string();
    if !ws_root.exists() {
        return WorkspaceContextFull {
            exists: false,
            path: path_str,
            agents_md_bytes: 0,
            agents_md_kb: 0.0,
            skills_count: 0,
            skills_md_bytes: 0,
            skills_frontmatter_chars: 0,
            skills: Vec::new(),
            subagent_presets_count: 0,
            subagent_presets: Vec::new(),
            subagent_md_bytes: 0,
            duplicate_runtime_plugins: Vec::new(),
            mcp_servers: Vec::new(),
        };
    }

    let agents_bytes = std::fs::metadata(ws_root.join("AGENTS.md"))
        .map(|m| m.len())
        .unwrap_or(0);
    let skills_dir = ws_root.join(".agents").join("skills");
    let mut skills = Vec::new();
    if let Ok(rd) = std::fs::read_dir(&skills_dir) {
        let mut sdirs: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();
        sdirs.sort();
        for sdir in sdirs {
            let sk_md = sdir.join("SKILL.md");
            if sk_md.is_file() {
                let name = sdir
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("")
                    .to_owned();
                let md_bytes = std::fs::metadata(&sk_md).map(|m| m.len()).unwrap_or(0);
                let desc_chars = extract_frontmatter_desc_len(&sk_md);
                skills.push(WorkspaceSkillItem {
                    name,
                    md_bytes,
                    desc_chars,
                });
            }
        }
    }

    let sub_dir = ws_root.join(".agents").join("subagents");
    let mut preset_names = Vec::new();
    if let Ok(cat) =
        maint_core::sync::read_json_no_bom::<Value>(&sub_dir.join("subagent-catalog.json"))
    {
        if let Some(presets) = cat.get("presets").and_then(Value::as_object) {
            preset_names = presets.keys().cloned().collect();
            preset_names.sort();
        }
    }
    let mut agent_md_bytes = 0u64;
    if let Ok(rd) = std::fs::read_dir(sub_dir.join("agents")) {
        for ent in rd.flatten() {
            let p = ent.path();
            if p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("md") {
                agent_md_bytes =
                    agent_md_bytes.saturating_add(ent.metadata().map(|m| m.len()).unwrap_or(0));
            }
        }
    }

    let mut dup_injections = Vec::new();
    let mut ws_mcp_set: BTreeSet<String> = BTreeSet::new();
    let plugins_dir = ws_root.join(".agents").join("plugins");
    if let Ok(rd) = std::fs::read_dir(&plugins_dir) {
        let mut pdirs: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();
        pdirs.sort();
        for pdir in pdirs {
            let dup_rules = pdir.join("rules").join("AGENTS.md").is_file();
            let dup_skills = pdir.join("skills").is_dir();
            let pname = pdir
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_owned();
            if dup_rules || dup_skills {
                dup_injections.push(DupPluginEntry {
                    plugin: pname,
                    dup_rules,
                    dup_skills,
                });
            }
            if let Ok(mc) =
                maint_core::sync::read_json_no_bom::<Value>(&pdir.join("mcp_config.json"))
            {
                if let Some(m) = mc.get("mcpServers").and_then(Value::as_object) {
                    for k in m.keys() {
                        ws_mcp_set.insert(k.clone());
                    }
                }
            }
        }
    }

    let skills_md_bytes = skills.iter().map(|s| s.md_bytes).sum();
    let skills_fm_chars = skills
        .iter()
        .map(|s| s.desc_chars + s.name.len() + 60)
        .sum();
    WorkspaceContextFull {
        exists: true,
        path: path_str,
        agents_md_bytes: agents_bytes,
        agents_md_kb: round_n(agents_bytes as f64 / 1024.0, 2),
        skills_count: skills.len(),
        skills_md_bytes,
        skills_frontmatter_chars: skills_fm_chars,
        skills,
        subagent_presets_count: preset_names.len(),
        subagent_presets: preset_names,
        subagent_md_bytes: agent_md_bytes,
        duplicate_runtime_plugins: dup_injections,
        mcp_servers: ws_mcp_set.into_iter().collect(),
    }
}

#[cfg(test)]
mod mcp_audit_tests {
    use super::*;

    #[test]
    fn audit_magpie_and_mcp_allows_bundled_namespaces_and_flags_stale_dirs() {
        let Ok(td) = tempfile::tempdir() else { return };
        let home = td.path();
        let mcp_root = home.join(".my-agy").join("mcp");
        let cfg_dir = home.join(".my-cfg");
        assert!(std::fs::create_dir_all(cfg_dir.join("plugins")).is_ok());
        assert!(std::fs::write(
            cfg_dir.join("mcp_config.json"),
            r#"{"mcpServers":{"magpie":{}}}"#,
        )
        .is_ok());
        for d in [
            "magpie",
            "magpie-artifacts",
            "magpie-memory",
            "fetch",
            "time",
            "reverse-kit_rev",
        ] {
            assert!(std::fs::create_dir_all(mcp_root.join(d)).is_ok());
        }
        let cg = ContextGovCfg {
            enabled: Some(true),
            config_dir: cfg_dir.display().to_string(),
            expected_mcp_servers: vec!["magpie".to_owned()],
            ..Default::default()
        };
        let adapters = vec![AgentAdapterSpec {
            id: "my-agy".to_owned(),
            kind: "antigravity".to_owned(),
            store_paths: vec![home.join(".my-agy").display().to_string()],
            enabled: true,
            ..Default::default()
        }];
        let res = audit_magpie_and_mcp_with_cfg(home, &cg, &adapters);
        assert_eq!(res.mcp_schema_dir_count, 6);
        assert_eq!(res.stale_mcp_dirs, vec!["reverse-kit_rev".to_owned()]);
    }
}
