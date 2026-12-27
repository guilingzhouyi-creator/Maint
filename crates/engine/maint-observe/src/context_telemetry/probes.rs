use maint_core::config::{AgentAdapterSpec, ContextGovCfg};
use maint_core::math::round_n;
use serde_json::Value;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

pub use super::plugin_drift::{
    GlobalContextAudit, MonitoredPluginsDrift, PluginDriftItem, PluginRuleSize,
    check_monitored_plugins_drift,
};

pub use super::probes_gateway::{
    GatewayMcpAudit, GatewaySavedStats, SystemSyncAudit, audit_gateway_and_mcp,
    audit_gateway_and_mcp_for_main_dir, audit_gateway_and_mcp_with_cfg, audit_system_and_gc_state,
};
pub use super::probes_workspace::{
    DupPluginEntry, WorkspaceContextFull, WorkspaceSkillItem, audit_workspace_context,
};

pub const CONTEXT_SCHEMA_VERSION: u32 = 5;

#[inline]
pub(super) fn expand_home_path(raw: &str, home: &Path) -> PathBuf {
    maint_core::expand_home_and_env(raw, home)
}

#[inline]
fn is_path_sep(b: u8) -> bool {
    b == b'/' || b == b'\\'
}

#[inline]
fn skip_path_seps(bytes: &[u8], mut idx: usize) -> Option<usize> {
    let start = idx;
    while idx < bytes.len() && is_path_sep(bytes[idx]) {
        idx += 1;
    }
    (idx > start).then_some(idx)
}

#[inline]
pub(super) fn extract_ws_skill_name(raw_path: &str) -> Option<&str> {
    let bytes = raw_path.as_bytes();
    const PAT_AGENTS: &[u8] = b".agents";
    const PAT_SKILLS: &[u8] = b"skills";
    const PAT_SKILL_MD: &[u8] = b"skill.md";
    if bytes.len() < PAT_AGENTS.len() + PAT_SKILLS.len() + PAT_SKILL_MD.len() + 4 {
        return None;
    }
    let mut i = 0usize;
    while i + PAT_AGENTS.len() + 3 <= bytes.len() {
        if bytes[i..i + PAT_AGENTS.len()].eq_ignore_ascii_case(PAT_AGENTS)
            && let Some(after_agents) = skip_path_seps(bytes, i + PAT_AGENTS.len())
            && after_agents + PAT_SKILLS.len() <= bytes.len()
            && bytes[after_agents..after_agents + PAT_SKILLS.len()].eq_ignore_ascii_case(PAT_SKILLS)
            && let Some(name_start) = skip_path_seps(bytes, after_agents + PAT_SKILLS.len())
        {
            let mut name_end = name_start;
            while name_end < bytes.len()
                && (bytes[name_end].is_ascii_alphanumeric()
                    || bytes[name_end] == b'_'
                    || bytes[name_end] == b'-')
            {
                name_end += 1;
            }
            if name_end > name_start
                && let Some(md_start) = skip_path_seps(bytes, name_end)
                && md_start + PAT_SKILL_MD.len() <= bytes.len()
                && bytes[md_start..md_start + PAT_SKILL_MD.len()].eq_ignore_ascii_case(PAT_SKILL_MD)
            {
                return Some(&raw_path[name_start..name_end]);
            }
        }
        i += 1;
    }
    None
}

#[inline]
fn is_yaml_key_line(ln: &str) -> bool {
    let bytes = ln.as_bytes();
    if bytes.is_empty() || !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_') {
        return false;
    }
    let mut idx = 1usize;
    while idx < bytes.len() {
        let b = bytes[idx];
        if b == b':' {
            return true;
        }
        if !(b.is_ascii_alphanumeric() || b == b'_' || b == b'-') {
            return false;
        }
        idx += 1;
    }
    false
}

pub(super) fn extract_frontmatter_desc_len(skill_md: &Path) -> usize {
    use std::io::Read;
    let Ok(mut f) = std::fs::File::open(skill_md) else {
        return 0;
    };
    let mut buf = [0u8; 8192];
    let n = f.read(&mut buf).unwrap_or(0);
    let raw = String::from_utf8_lossy(&buf[..n]);
    let rest = if let Some(s) = raw.strip_prefix("---\r\n") {
        s
    } else if let Some(s) = raw.strip_prefix("---\n") {
        s
    } else {
        return 0;
    };
    let Some(end_off) = rest.find("\n---").map(|p| {
        if rest.as_bytes().get(p.saturating_sub(1)) == Some(&b'\r') {
            p - 1
        } else {
            p
        }
    }) else {
        return 0;
    };
    let fm = &rest[..end_off];
    let mut in_desc = false;
    let mut desc_chars = 0usize;
    let mut has_part = false;
    for ln in fm.lines() {
        if !in_desc {
            if let Some(after) = ln.strip_prefix("description:") {
                in_desc = true;
                let first = after.trim();
                if !first.is_empty() && !matches!(first, ">-" | ">" | "|-" | "|") {
                    desc_chars += first.chars().count();
                    has_part = true;
                }
            }
            continue;
        }
        if is_yaml_key_line(ln) {
            break;
        }
        let t = ln.trim();
        if has_part {
            desc_chars += 1;
        }
        desc_chars += t.chars().count();
        has_part = true;
    }
    desc_chars
}

pub(super) fn dir_files_size(root: &Path) -> u64 {
    maint_core::kernel_probe_port()
        .get_dir_stats(root, false)
        .logical_bytes
}

#[must_use]
pub fn audit_global_context(home: &Path) -> GlobalContextAudit {
    audit_global_context_with_cfg(home, &ContextGovCfg::default())
}

#[derive(Default)]
pub(super) struct PluginCatalogScan {
    pub(super) disabled_plugins: BTreeSet<String>,
    pub(super) plugin_rules: Vec<PluginRuleSize>,
    pub(super) plugin_mcp_servers: Vec<String>,
    pub(super) forbidden_plugins_enabled: Vec<String>,
}

fn effective_global_rule_names(cg: &ContextGovCfg) -> Vec<&str> {
    let custom: Vec<&str> = cg
        .global_rule_files
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    if custom.is_empty() {
        vec!["AGENTS.md"]
    } else {
        custom
    }
}

pub(super) fn scan_global_plugin_catalog(cfg_dir: &Path, cg: &ContextGovCfg) -> PluginCatalogScan {
    let mut scan = PluginCatalogScan::default();
    if let Ok(data) = maint_core::sync::read_json_no_bom::<Value>(&cfg_dir.join("config.json"))
        && let Some(plugins) = data.get("plugins").and_then(Value::as_object)
    {
        for (name, meta) in plugins {
            if meta.get("enabled").and_then(Value::as_bool) == Some(false) {
                scan.disabled_plugins.insert(name.clone());
            }
        }
    }
    let plugins_dir = cfg_dir.join("plugins");
    if let Ok(rd) = std::fs::read_dir(&plugins_dir) {
        let mut pdirs: Vec<(String, PathBuf)> = rd
            .flatten()
            .filter_map(|e| {
                let p = e.path();
                p.is_dir().then(|| {
                    let pname = e.file_name().to_string_lossy().into_owned();
                    (pname, p)
                })
            })
            .collect();
        pdirs.sort_by(|a, b| a.1.cmp(&b.1));
        let rule_names = effective_global_rule_names(cg);
        for (pname, pdir) in pdirs {
            if scan.disabled_plugins.contains(&pname) {
                continue;
            }
            if cg
                .forbidden_plugins
                .iter()
                .any(|f| !f.trim().is_empty() && f.trim().eq_ignore_ascii_case(&pname))
            {
                scan.forbidden_plugins_enabled.push(pname.clone());
            }
            let mut rb = 0u64;
            for rname in &rule_names {
                for cand in [pdir.join("rules").join(rname), pdir.join(rname)] {
                    if let Ok(meta) = std::fs::metadata(&cand)
                        && meta.is_file()
                    {
                        rb = rb.saturating_add(meta.len());
                    }
                }
            }
            if rb > 0 {
                scan.plugin_rules.push(PluginRuleSize {
                    plugin: pname.clone(),
                    bytes: rb,
                });
            }
            if let Ok(v) =
                maint_core::sync::read_json_no_bom::<Value>(&pdir.join("mcp_config.json"))
                && let Some(srvs) = v.get("mcpServers").and_then(Value::as_object)
            {
                for sk in srvs.keys() {
                    scan.plugin_mcp_servers.push(format!("{pname}_{sk}"));
                }
            }
        }
    }
    scan
}

fn measure_global_rule_files(cfg_dir: &Path, cg: &ContextGovCfg) -> u64 {
    let mut sum = 0u64;
    for name in effective_global_rule_names(cg) {
        if let Ok(meta) = std::fs::metadata(cfg_dir.join(name))
            && meta.is_file()
        {
            sum = sum.saturating_add(meta.len());
        }
    }
    sum
}

pub(super) fn audit_global_and_gateway_single_pass(
    home: &Path,
    main_dir: Option<&Path>,
    cg: &ContextGovCfg,
    adapters: &[AgentAdapterSpec],
) -> (GlobalContextAudit, GatewayMcpAudit) {
    let active_cfg = cg
        .enabled
        .unwrap_or(!cg.config_dir.trim().is_empty() || !cg.expected_mcp_servers.is_empty());
    let cfg_dir =
        (!cg.config_dir.trim().is_empty()).then(|| expand_home_path(cg.config_dir.trim(), home));
    let scan = cfg_dir
        .as_deref()
        .map(|cd| scan_global_plugin_catalog(cd, cg))
        .unwrap_or_default();

    let glob = if !cg
        .enabled
        .unwrap_or(!cg.config_dir.trim().is_empty() || !cg.monitored_plugins.is_empty())
        || cfg_dir.is_none()
    {
        GlobalContextAudit {
            global_rules_bytes: 0,
            global_rules_kb: 0.0,
            plugin_rules: Vec::new(),
            total_global_rule_bytes: 0,
            total_global_rule_kb: 0.0,
            disabled_plugins: Vec::new(),
            forbidden_plugins_enabled: Vec::new(),
            plugin_drift: check_monitored_plugins_drift(home, cg),
        }
    } else if let Some(ref cdir) = cfg_dir {
        let glob_rule_bytes = measure_global_rule_files(cdir, cg);
        let total_bytes = glob_rule_bytes + scan.plugin_rules.iter().map(|r| r.bytes).sum::<u64>();
        GlobalContextAudit {
            global_rules_bytes: glob_rule_bytes,
            global_rules_kb: round_n(glob_rule_bytes as f64 / 1024.0, 2),
            plugin_rules: scan.plugin_rules.clone(),
            total_global_rule_bytes: total_bytes,
            total_global_rule_kb: round_n(total_bytes as f64 / 1024.0, 2),
            disabled_plugins: scan.disabled_plugins.iter().cloned().collect(),
            forbidden_plugins_enabled: scan.forbidden_plugins_enabled.clone(),
            plugin_drift: check_monitored_plugins_drift(home, cg),
        }
    } else {
        GlobalContextAudit::default()
    };

    let mag = super::probes_gateway::audit_gateway_and_mcp_with_scan(
        home,
        main_dir,
        cg,
        adapters,
        active_cfg,
        cfg_dir.as_deref(),
        &scan.plugin_mcp_servers,
    );
    (glob, mag)
}

#[must_use]
pub fn audit_global_context_with_cfg(home: &Path, cg: &ContextGovCfg) -> GlobalContextAudit {
    let active = cg
        .enabled
        .unwrap_or(!cg.config_dir.trim().is_empty() || !cg.monitored_plugins.is_empty());
    if !active || cg.config_dir.trim().is_empty() {
        return GlobalContextAudit {
            global_rules_bytes: 0,
            global_rules_kb: 0.0,
            plugin_rules: Vec::new(),
            total_global_rule_bytes: 0,
            total_global_rule_kb: 0.0,
            disabled_plugins: Vec::new(),
            forbidden_plugins_enabled: Vec::new(),
            plugin_drift: check_monitored_plugins_drift(home, cg),
        };
    }
    let cfg_dir = expand_home_path(cg.config_dir.trim(), home);
    let glob_rule_bytes = measure_global_rule_files(&cfg_dir, cg);
    let scan = scan_global_plugin_catalog(&cfg_dir, cg);
    let total_bytes = glob_rule_bytes + scan.plugin_rules.iter().map(|r| r.bytes).sum::<u64>();

    GlobalContextAudit {
        global_rules_bytes: glob_rule_bytes,
        global_rules_kb: round_n(glob_rule_bytes as f64 / 1024.0, 2),
        plugin_rules: scan.plugin_rules,
        total_global_rule_bytes: total_bytes,
        total_global_rule_kb: round_n(total_bytes as f64 / 1024.0, 2),
        disabled_plugins: scan.disabled_plugins.into_iter().collect(),
        forbidden_plugins_enabled: scan.forbidden_plugins_enabled,
        plugin_drift: check_monitored_plugins_drift(home, cg),
    }
}
