use crate::charts::{parse_utc_flex, round_n, val_bool, val_f64, val_i64, val_str};
use crate::usage_ledger::now_unix_secs;
use chrono::{DateTime, Duration, Utc};
use maint_core::config::{expand_env_vars, Policy};
use maint_core::error::Result;
use maint_core::logging::{write_maint_event, LogLevel, MaintEvent};
use maint_core::sync::write_atomic_utf8;
use regex::Regex;
use rusqlite::{Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::time::Instant;

pub const CONTEXT_SCHEMA_VERSION: u32 = 4;

fn expand_home_path(raw: &str, home: &Path) -> PathBuf {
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

struct CtxRegexes {
    ws_skill: Regex,
    frontmatter: Regex,
    yaml_key: Regex,
}

fn ctx_rxs() -> &'static CtxRegexes {
    static RX: OnceLock<CtxRegexes> = OnceLock::new();
    #[allow(clippy::expect_used)]
    RX.get_or_init(|| CtxRegexes {
        ws_skill: Regex::new(r"(?i)\.agents[/\\]+skills[/\\]+([a-z0-9-]+)[/\\]+SKILL\.md")
            .expect("static regex"),
        frontmatter: Regex::new(r"(?s)^---\r?\n(.*?)\r?\n---").expect("static regex"),
        yaml_key: Regex::new(r"^[A-Za-z_][\w-]*:").expect("static regex"),
    })
}

fn extract_frontmatter_desc_len(skill_md: &Path) -> usize {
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

fn dir_files_size(root: &Path) -> u64 {
    let mut tot = 0u64;
    let mut stack = vec![root.to_path_buf()];
    while let Some(cur) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&cur) else {
            continue;
        };
        for ent in rd.flatten() {
            let p = ent.path();
            let Ok(meta) = std::fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                continue;
            }
            if meta.is_dir() {
                stack.push(p);
            } else if meta.is_file() {
                tot = tot.saturating_add(meta.len());
            }
        }
    }
    tot
}

#[derive(Debug, Clone, Serialize)]
pub struct PluginRuleSize {
    pub plugin: String,
    pub bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct AgyFastDrift {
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

fn check_agy_fast_drift(cfg_dir: &Path) -> AgyFastDrift {
    let read_eager = |mcp_path: &Path, server_key: &str| -> Vec<String> {
        let mut out = Vec::new();
        if let Ok(raw) = std::fs::read_to_string(mcp_path) {
            if let Ok(val) =
                serde_json::from_str::<Value>(raw.strip_prefix('\u{FEFF}').unwrap_or(&raw))
            {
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
        }
        out
    };

    let pdir = cfg_dir.join("plugins").join("agy-fast");
    let eager_tools = read_eager(&pdir.join("mcp_config.json"), "fast");
    let rule_bytes = std::fs::metadata(pdir.join("rules").join("AGENTS.md"))
        .map(|m| m.len())
        .unwrap_or(0);

    let dm_dir = cfg_dir.join("plugins").join("dev-memory");
    let devmem_eager_tools = read_eager(&dm_dir.join("mcp_config.json"), "devmem");
    let devmem_rule_bytes = std::fs::metadata(dm_dir.join("rules").join("AGENTS.md"))
        .map(|m| m.len())
        .unwrap_or(0);

    let drifted = eager_tools.iter().any(|t| t == "read_slices")
        || rule_bytes > 1200
        || devmem_eager_tools
            .iter()
            .any(|t| t == "devmem_supersede" || t == "devmem_stats")
        || devmem_rule_bytes > 1400;

    AgyFastDrift {
        eager_tools,
        rule_bytes,
        devmem_eager_tools,
        devmem_rule_bytes,
        drifted,
    }
}

#[must_use]
pub fn audit_global_context(home: &Path) -> GlobalContextAudit {
    let cfg_dir = home.join(".gemini").join("config");
    let gemini_md = cfg_dir.join("GEMINI.md");
    let gemini_bytes = std::fs::metadata(&gemini_md).map(|m| m.len()).unwrap_or(0);

    let mut disabled_set: BTreeSet<String> = BTreeSet::new();
    let cfg_json = cfg_dir.join("config.json");
    if let Ok(raw) = std::fs::read_to_string(&cfg_json) {
        if let Ok(data) =
            serde_json::from_str::<Value>(raw.strip_prefix('\u{FEFF}').unwrap_or(&raw))
        {
            if let Some(plugins) = data.get("plugins").and_then(Value::as_object) {
                for (name, meta) in plugins {
                    if meta.get("enabled").and_then(Value::as_bool) == Some(false) {
                        disabled_set.insert(name.clone());
                    }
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
        agy_fast_drift: check_agy_fast_drift(&cfg_dir),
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
    let bili_p = home.join(".config").join("magpie").join("bili-saved.json");
    let mut bili_saved = BiliSavedStats::default();
    if let Ok(raw) = std::fs::read_to_string(&bili_p) {
        if let Ok(b) = serde_json::from_str::<Value>(raw.strip_prefix('\u{FEFF}').unwrap_or(&raw)) {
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

    let active_mcp = ["agy-fast_fast", "dev-memory_devmem", "magpie"];
    let mcp_dir = home.join(".gemini").join("antigravity").join("mcp");
    let mut stale_dirs = Vec::new();
    let mut total_mcp_bytes = 0u64;
    let mut dir_cnt = 0usize;
    if let Ok(rd) = std::fs::read_dir(&mcp_dir) {
        let mut dirs: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();
        dirs.sort();
        dir_cnt = dirs.len();
        for d in dirs {
            total_mcp_bytes = total_mcp_bytes.saturating_add(dir_files_size(&d));
            let name = d
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_owned();
            if !active_mcp.contains(&name.as_str()) {
                stale_dirs.push(name);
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
    if let Ok(raw) = std::fs::read_to_string(&ag_p) {
        if let Ok(ag) = serde_json::from_str::<Value>(raw.strip_prefix('\u{FEFF}').unwrap_or(&raw))
        {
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
    }
    if let Ok(raw) = std::fs::read_to_string(&au_p) {
        if let Ok(au) = serde_json::from_str::<Value>(raw.strip_prefix('\u{FEFF}').unwrap_or(&raw))
        {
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
    }
    info
}

#[derive(Debug, Clone, Serialize)]
pub struct RtkLeakItem {
    pub family: String,
    pub calls: i64,
    #[serde(rename = "outputTokens")]
    pub output_tokens: i64,
    #[serde(rename = "savedPct")]
    pub saved_pct: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct RtkLeaksAudit {
    pub exists: bool,
    #[serde(rename = "configExists")]
    pub config_exists: bool,
    #[serde(rename = "activeFilters")]
    pub active_filters: usize,
    #[serde(rename = "commands30d")]
    pub commands_30d: i64,
    #[serde(rename = "outputTokens30d")]
    pub output_tokens_30d: i64,
    #[serde(rename = "savedPct30d")]
    pub saved_pct_30d: f64,
    #[serde(rename = "savedPct7d")]
    pub saved_pct_7d: Option<f64>,
    #[serde(rename = "allTimeCommands")]
    pub all_time_commands: i64,
    #[serde(rename = "allTimeSavedTokens")]
    pub all_time_saved_tokens: i64,
    #[serde(rename = "allTimeSavedPct")]
    pub all_time_saved_pct: f64,
    #[serde(rename = "oversizedExcluded")]
    pub oversized_excluded: i64,
    #[serde(rename = "parseFailures30d")]
    pub parse_failures_30d: i64,
    #[serde(rename = "recallElisions")]
    pub recall_elisions: i64,
    #[serde(rename = "recallCount")]
    pub recall_count: i64,
    #[serde(rename = "recallRatePct")]
    pub recall_rate_pct: f64,
    pub leaks: Vec<RtkLeakItem>,
}

fn run_rtk_gain_json() -> Option<Value> {
    let mut cmd = Command::new("rtk");
    cmd.args(["gain", "-a", "-f", "json"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000);
    }
    let mut child = cmd.spawn().ok()?;
    let out_h = child.stdout.take();
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut o) = out_h {
            let _ = o.read_to_end(&mut buf);
        }
        buf
    });
    let deadline = Instant::now() + std::time::Duration::from_secs(5);
    let mut ok = false;
    loop {
        match child.try_wait() {
            Ok(Some(st)) => {
                ok = st.success();
                break;
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(40));
            }
            Err(_) => break,
        }
    }
    let bytes = reader.join().unwrap_or_default();
    if !ok {
        return None;
    }
    serde_json::from_slice::<Value>(&bytes).ok()
}

#[must_use]
pub fn audit_rtk_leaks(rolling_days: i64) -> RtkLeaksAudit {
    let local_app = std::env::var("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(expand_env_vars(r"%USERPROFILE%\AppData\Local")));
    let roam_app = std::env::var("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(expand_env_vars(r"%USERPROFILE%\AppData\Roaming")));

    let db_path = local_app.join("rtk").join("history.db");
    let recall_path = local_app.join("rtk").join("recall.db");
    let cfg_exists = roam_app.join("rtk").join("config.toml").is_file();
    let flt_path = roam_app.join("rtk").join("filters.toml");
    let active_filters = std::fs::read_to_string(&flt_path)
        .map(|s| {
            s.lines()
                .filter(|ln| ln.trim().starts_with("[filters."))
                .count()
        })
        .unwrap_or(0);

    let gain_json = run_rtk_gain_json();
    let summary_val = gain_json.as_ref().and_then(|g| g.get("summary"));
    let recent7d_pct = gain_json
        .as_ref()
        .and_then(|g| g.get("daily"))
        .and_then(Value::as_array)
        .and_then(|arr| {
            let skip = arr.len().saturating_sub(7);
            let mut in7 = 0i64;
            let mut sav7 = 0i64;
            for item in &arr[skip..] {
                in7 += val_i64(item, "input_tokens").unwrap_or(0);
                sav7 += val_i64(item, "saved_tokens").unwrap_or(0);
            }
            if in7 > 0 {
                Some(round_n(sav7 as f64 * 100.0 / in7 as f64, 1))
            } else {
                None
            }
        });

    let (mut elisions_tot, mut recalls_tot) = (0i64, 0i64);
    if recall_path.is_file() {
        if let Ok(rcon) = Connection::open_with_flags(
            &recall_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        ) {
            if let Ok((el, rc)) = rcon.query_row(
                "SELECT COALESCE(SUM(elisions),0), COALESCE(SUM(recalls),0) FROM recall_stats",
                [],
                |r| Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?)),
            ) {
                elisions_tot = el;
                recalls_tot = rc;
            }
        }
    }

    if !db_path.is_file() {
        return RtkLeaksAudit {
            exists: false,
            config_exists: cfg_exists,
            active_filters,
            commands_30d: 0,
            output_tokens_30d: 0,
            saved_pct_30d: 0.0,
            saved_pct_7d: None,
            all_time_commands: 0,
            all_time_saved_tokens: 0,
            all_time_saved_pct: 0.0,
            oversized_excluded: 0,
            parse_failures_30d: 0,
            recall_elisions: elisions_tot,
            recall_count: recalls_tot,
            recall_rate_pct: 0.0,
            leaks: Vec::new(),
        };
    }

    let cutoff = (Utc::now() - Duration::days(rolling_days))
        .format("%Y-%m-%dT%H:%M:%S")
        .to_string();
    let (mut tot_cmd, mut tot_in, mut tot_out, mut tot_sav, mut parse_fail_30d) =
        (0i64, 0i64, 0i64, 0i64, 0i64);
    let mut leaks = Vec::new();
    if let Ok(con) = Connection::open_with_flags(
        &db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    ) {
        if let Ok((c, i, o, s)) = con.query_row(
            "SELECT COUNT(*), COALESCE(SUM(input_tokens),0), COALESCE(SUM(output_tokens),0), COALESCE(SUM(saved_tokens),0) \
             FROM commands WHERE timestamp >= ?1",
            [cutoff.as_str()],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        ) {
            tot_cmd = c;
            tot_in = i;
            tot_out = o;
            tot_sav = s;
        }
        if let Ok(pf) = con.query_row(
            "SELECT COUNT(*) FROM parse_failures WHERE timestamp >= ?1",
            [cutoff.as_str()],
            |r| r.get::<_, i64>(0),
        ) {
            parse_fail_30d = pf;
        }
        if let Ok(mut stmt) = con.prepare(
            "SELECT \
               CASE \
                 WHEN original_cmd LIKE 'npm run %' THEN substr(original_cmd, 1, 32) \
                 WHEN original_cmd LIKE 'godot %' THEN 'godot' \
                 WHEN original_cmd LIKE 'python %' OR original_cmd LIKE 'python3 %' THEN 'python' \
                 WHEN original_cmd LIKE 'pwsh %' THEN 'pwsh' \
                 WHEN original_cmd LIKE 'git status%' THEN 'git status' \
                 WHEN rtk_cmd LIKE 'rtk rg%' THEN 'rg (rtk/shell)' \
                 ELSE substr(original_cmd, 1, 24) \
               END AS family, \
               COUNT(*) AS n, SUM(input_tokens) AS inp, SUM(output_tokens) AS outp, SUM(saved_tokens) AS sav \
             FROM commands WHERE timestamp >= ?1 \
             GROUP BY family HAVING outp >= 50000 AND (sav * 100.0 / MAX(inp, 1)) < 10.0 \
             ORDER BY outp DESC LIMIT 6",
        ) {
            if let Ok(rows) = stmt.query_map([cutoff.as_str()], |r| {
                let fam: String = r.get(0)?;
                let n: i64 = r.get(1)?;
                let inp: i64 = r.get(2)?;
                let outp: i64 = r.get(3)?;
                let sav: i64 = r.get(4)?;
                Ok(RtkLeakItem {
                    family: fam.trim().to_owned(),
                    calls: n,
                    output_tokens: outp,
                    saved_pct: round_n(sav as f64 * 100.0 / inp.max(1) as f64, 2),
                })
            }) {
                leaks.extend(rows.flatten());
            }
        }
    }

    let sav_pct = if tot_in > 0 {
        round_n(tot_sav as f64 * 100.0 / tot_in as f64, 1)
    } else {
        0.0
    };
    let recall_pct = if elisions_tot > 0 {
        round_n(recalls_tot as f64 * 100.0 / elisions_tot as f64, 2)
    } else {
        0.0
    };

    RtkLeaksAudit {
        exists: true,
        config_exists: cfg_exists,
        active_filters,
        commands_30d: tot_cmd,
        output_tokens_30d: tot_out,
        saved_pct_30d: sav_pct,
        saved_pct_7d: recent7d_pct,
        all_time_commands: summary_val
            .and_then(|s| val_i64(s, "total_commands"))
            .unwrap_or(0),
        all_time_saved_tokens: summary_val
            .and_then(|s| val_i64(s, "total_saved"))
            .unwrap_or(0),
        all_time_saved_pct: round_n(
            summary_val
                .and_then(|s| val_f64(s, "avg_savings_pct"))
                .unwrap_or(0.0),
            1,
        ),
        oversized_excluded: summary_val
            .and_then(|s| val_i64(s, "oversized_excluded"))
            .unwrap_or(0),
        parse_failures_30d: parse_fail_30d,
        recall_elisions: elisions_tot,
        recall_count: recalls_tot,
        recall_rate_pct: recall_pct,
        leaks,
    }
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
    if let Ok(raw) = std::fs::read_to_string(sub_dir.join("subagent-catalog.json")) {
        if let Ok(cat) = serde_json::from_str::<Value>(raw.strip_prefix('\u{FEFF}').unwrap_or(&raw))
        {
            if let Some(presets) = cat.get("presets").and_then(Value::as_object) {
                preset_names = presets.keys().cloned().collect();
                preset_names.sort();
            }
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
            if let Ok(raw) = std::fs::read_to_string(pdir.join("mcp_config.json")) {
                if let Ok(mc) =
                    serde_json::from_str::<Value>(raw.strip_prefix('\u{FEFF}').unwrap_or(&raw))
                {
                    if let Some(m) = mc.get("mcpServers").and_then(Value::as_object) {
                        for k in m.keys() {
                            ws_mcp_set.insert(k.clone());
                        }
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

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct TranscriptCacheEntry {
    pub size: u64,
    pub mtime: f64,
    pub steps: usize,
    #[serde(rename = "sumIn")]
    pub sum_in: i64,
    #[serde(rename = "sumCache")]
    pub sum_cache: i64,
    #[serde(rename = "skillReads")]
    pub skill_reads: BTreeMap<String, usize>,
    #[serde(rename = "subagentCalls")]
    pub subagent_calls: BTreeMap<String, usize>,
    #[serde(rename = "mcpCalls")]
    pub mcp_calls: BTreeMap<String, usize>,
}

fn parse_one_transcript(tpath: &Path, size: u64, mtime: f64) -> TranscriptCacheEntry {
    let mut rec = TranscriptCacheEntry {
        size,
        mtime,
        ..Default::default()
    };
    let rx = ctx_rxs();
    let Ok(f) = File::open(tpath) else { return rec };
    let reader = BufReader::new(f);
    for line_res in reader.lines() {
        let Ok(line) = line_res else { continue };
        if !line.contains("\"PLANNER_RESPONSE\"") {
            continue;
        }
        let Ok(obj) = serde_json::from_str::<Value>(&line) else {
            continue;
        };
        rec.steps += 1;
        rec.sum_in += val_i64(&obj, "input_tokens").unwrap_or(0);
        rec.sum_cache += val_i64(&obj, "cache_read_tokens").unwrap_or(0);

        let tc_parsed: Option<Vec<Value>> = match obj.get("tool_calls") {
            Some(Value::Array(arr)) => Some(arr.clone()),
            Some(Value::String(s)) if !s.is_empty() && s != "[]" => {
                serde_json::from_str::<Vec<Value>>(s).ok()
            }
            _ => None,
        };
        let Some(tcs) = tc_parsed else { continue };
        for tc in tcs {
            let Some(name) = val_str(&tc, "name") else {
                continue;
            };
            let Some(args) = tc.get("args") else { continue };
            if !args.is_object() {
                continue;
            }
            match name.as_str() {
                "read_file" | "view_file" => {
                    let raw_p = val_str(args, "Path")
                        .or_else(|| val_str(args, "AbsolutePath"))
                        .unwrap_or_default()
                        .replace(r"\\", r"\");
                    if let Some(c) = rx.ws_skill.captures(&raw_p) {
                        *rec.skill_reads.entry(c[1].to_owned()).or_insert(0) += 1;
                    }
                }
                "invoke_subagent" => {
                    let tn = val_str(args, "TypeName")
                        .unwrap_or_default()
                        .trim_matches('"')
                        .to_owned();
                    if !tn.is_empty() && tn.len() < 60 {
                        *rec.subagent_calls.entry(tn).or_insert(0) += 1;
                    }
                }
                "call_mcp_tool" => {
                    let sn = val_str(args, "ServerName")
                        .unwrap_or_default()
                        .trim_matches('"')
                        .to_owned();
                    if !sn.is_empty() {
                        *rec.mcp_calls.entry(sn).or_insert(0) += 1;
                    }
                }
                other if other.starts_with("mcp_") => {
                    let mut it = other.split('_');
                    let _ = it.next();
                    if let Some(srv) = it.next() {
                        if !srv.is_empty() {
                            *rec.mcp_calls.entry(srv.to_owned()).or_insert(0) += 1;
                        }
                    }
                }
                _ => {}
            }
        }
    }
    rec
}

struct TranscriptAgg {
    sessions_total: usize,
    sessions_30d: usize,
    steps_30d: usize,
    sum_in_30d: i64,
    sum_cache_30d: i64,
    skill_all: HashMap<String, usize>,
    skill_30d: HashMap<String, usize>,
    skill_14d: HashMap<String, usize>,
    skill_sessions: HashMap<String, usize>,
    sub_all: HashMap<String, usize>,
    sub_30d: HashMap<String, usize>,
    sub_sessions: HashMap<String, usize>,
    mcp_all: HashMap<String, usize>,
    mcp_30d: HashMap<String, usize>,
}

fn collect_transcript_telemetry(
    home: &Path,
    cache_path: &Path,
    rolling_days: i64,
    recent_days: i64,
) -> (TranscriptAgg, usize) {
    let brain_dir = home.join(".gemini").join("antigravity").join("brain");
    let cache: HashMap<String, TranscriptCacheEntry> = std::fs::read_to_string(cache_path)
        .ok()
        .and_then(|raw| serde_json::from_str(raw.strip_prefix('\u{FEFF}').unwrap_or(&raw)).ok())
        .unwrap_or_default();

    let now = now_unix_secs();
    let mut new_cache: BTreeMap<String, TranscriptCacheEntry> = BTreeMap::new();
    let mut agg = TranscriptAgg {
        sessions_total: 0,
        sessions_30d: 0,
        steps_30d: 0,
        sum_in_30d: 0,
        sum_cache_30d: 0,
        skill_all: HashMap::new(),
        skill_30d: HashMap::new(),
        skill_14d: HashMap::new(),
        skill_sessions: HashMap::new(),
        sub_all: HashMap::new(),
        sub_30d: HashMap::new(),
        sub_sessions: HashMap::new(),
        mcp_all: HashMap::new(),
        mcp_30d: HashMap::new(),
    };
    let mut parsed_fresh = 0usize;

    if let Ok(rd) = std::fs::read_dir(&brain_dir) {
        for ent in rd.flatten() {
            let conv_dir = ent.path();
            let tpath = conv_dir
                .join(".system_generated")
                .join("logs")
                .join("transcript.jsonl");
            let Ok(meta) = std::fs::metadata(&tpath) else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            let sz = meta.len();
            let mt = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs_f64())
                .unwrap_or(0.0);
            let cid = conv_dir
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_owned();
            let rec = match cache.get(&cid) {
                Some(c) if c.size == sz && (c.mtime - mt).abs() < 0.01 => c.clone(),
                _ => {
                    parsed_fresh += 1;
                    parse_one_transcript(&tpath, sz, mt)
                }
            };
            new_cache.insert(cid, rec.clone());

            let age_days = (now - mt) / 86_400.0;
            let in_roll = age_days <= rolling_days as f64;
            let in_recent = age_days <= recent_days as f64;
            agg.sessions_total += 1;
            if in_roll {
                agg.sessions_30d += 1;
                agg.steps_30d += rec.steps;
                agg.sum_in_30d += rec.sum_in;
                agg.sum_cache_30d += rec.sum_cache;
            }
            for (sk, cnt) in &rec.skill_reads {
                *agg.skill_all.entry(sk.clone()).or_insert(0) += *cnt;
                *agg.skill_sessions.entry(sk.clone()).or_insert(0) += 1;
                if in_roll {
                    *agg.skill_30d.entry(sk.clone()).or_insert(0) += *cnt;
                }
                if in_recent {
                    *agg.skill_14d.entry(sk.clone()).or_insert(0) += *cnt;
                }
            }
            for (sb, cnt) in &rec.subagent_calls {
                *agg.sub_all.entry(sb.clone()).or_insert(0) += *cnt;
                *agg.sub_sessions.entry(sb.clone()).or_insert(0) += 1;
                if in_roll {
                    *agg.sub_30d.entry(sb.clone()).or_insert(0) += *cnt;
                }
            }
            for (mc, cnt) in &rec.mcp_calls {
                *agg.mcp_all.entry(mc.clone()).or_insert(0) += *cnt;
                if in_roll {
                    *agg.mcp_30d.entry(mc.clone()).or_insert(0) += *cnt;
                }
            }
        }
    }

    if let Ok(js) = serde_json::to_string(&new_cache) {
        let _ = write_atomic_utf8(cache_path, &js);
    }
    (agg, parsed_fresh)
}

#[derive(Debug, Clone, Serialize)]
pub struct SkillUsageRow {
    pub name: String,
    #[serde(rename = "mdBytes")]
    pub md_bytes: u64,
    #[serde(rename = "descChars")]
    pub desc_chars: usize,
    pub reads30d: usize,
    pub reads14d: usize,
    #[serde(rename = "readsAll")]
    pub reads_all: usize,
    pub sessions: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct SubagentUsageRow {
    pub preset: String,
    pub calls30d: usize,
    #[serde(rename = "callsAll")]
    pub calls_all: usize,
    pub sessions: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct ColdMcpRow {
    pub server: String,
    pub calls30d: usize,
    #[serde(rename = "callsAll")]
    pub calls_all: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct ContextConstraint {
    pub id: String,
    pub pass: bool,
    pub sev: String,
    pub tier: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ContextTelemetryReport {
    #[serde(rename = "schemaVersion")]
    pub schema_version: u32,
    #[serde(rename = "generatedAt")]
    pub generated_at: String,
    #[serde(rename = "rollingDays")]
    pub rolling_days: i64,
    #[serde(rename = "recentDays")]
    pub recent_days: i64,
    #[serde(rename = "parsedFreshTranscripts")]
    pub parsed_fresh_transcripts: usize,
    pub global: GlobalContextAudit,
    pub rtk: RtkLeaksAudit,
    pub magpie: MagpieMcpAudit,
    #[serde(rename = "systemSync")]
    pub system_sync: SystemSyncAudit,
    pub workspace: Value,
    pub totals: Value,
    pub telemetry: Value,
    #[serde(rename = "skillUsage")]
    pub skill_usage: Vec<SkillUsageRow>,
    #[serde(rename = "subagentUsage")]
    pub subagent_usage: Vec<SubagentUsageRow>,
    pub candidates: Value,
    #[serde(rename = "rulesHealthy")]
    pub rules_healthy: bool,
    pub recommendations: Vec<String>,
}

/// Generate `analytics\context\context-analytics-latest.json` (`context_telemetry.py`).
pub fn build_context_analytics(
    home: &Path,
    out_dir: &Path,
    policy: &Policy,
) -> Result<ContextTelemetryReport> {
    let cg = &policy.context_governance;
    let rolling_days = if cg.rolling_days > 0 {
        cg.rolling_days as i64
    } else {
        30
    };
    let recent_days = if cg.recent_days > 0 {
        cg.recent_days as i64
    } else {
        14
    };
    let primary_ws = if cg.primary_workspace.is_empty() {
        "R:/CODE/vscode-extensions"
    } else {
        cg.primary_workspace.as_str()
    };
    let max_glob_kb = if cg.max_global_gemini_kb > 0.0 {
        cg.max_global_gemini_kb
    } else {
        4.5
    };
    let max_tot_rules_kb = if cg.max_total_rules_kb > 0.0 {
        cg.max_total_rules_kb
    } else {
        20.0
    };
    let cold_sk_min_bytes = if cg.cold_skill_min_bytes > 0 {
        cg.cold_skill_min_bytes as u64
    } else {
        2500
    };

    let ws_root = expand_home_path(primary_ws, home);
    let glob_ctx = audit_global_context(home);
    let ws_ctx = audit_workspace_context(&ws_root);
    let rtk_ctx = audit_rtk_leaks(rolling_days);
    let magpie_ctx = audit_magpie_and_mcp(home);
    let sys_ctx = audit_system_and_gc_state(out_dir);

    let ctx_dir = out_dir.join("analytics").join("context");
    let (agg, parsed_fresh) = collect_transcript_telemetry(
        home,
        &ctx_dir.join("context-cache.json"),
        rolling_days,
        recent_days,
    );

    let steps30 = agg.steps_30d as i64;
    let avg_in = if steps30 > 0 {
        (agg.sum_in_30d as f64 / steps30 as f64).round() as i64
    } else {
        0
    };
    let avg_cache = if steps30 > 0 {
        (agg.sum_cache_30d as f64 / steps30 as f64).round() as i64
    } else {
        0
    };
    let tot_ic = agg.sum_in_30d + agg.sum_cache_30d;
    let hit_pct = if tot_ic > 0 {
        round_n(agg.sum_cache_30d as f64 * 100.0 / tot_ic as f64, 1)
    } else {
        0.0
    };

    let max_cold_sk = if cg.cold_skill_max_reads_30d > 0 {
        cg.cold_skill_max_reads_30d as usize
    } else {
        2
    };
    let cold_sub_max = cg.cold_subagent_max_calls_30d as usize;
    let cold_mcp_max = if cg.cold_mcp_max_calls_30d > 0 {
        cg.cold_mcp_max_calls_30d as usize
    } else {
        1
    };

    let mut skill_usage = Vec::new();
    let mut cold_skills = Vec::new();
    for sk in &ws_ctx.skills {
        let r30 = *agg.skill_30d.get(&sk.name).unwrap_or(&0);
        let r14 = *agg.skill_14d.get(&sk.name).unwrap_or(&0);
        let rall = *agg.skill_all.get(&sk.name).unwrap_or(&0);
        let row = SkillUsageRow {
            name: sk.name.clone(),
            md_bytes: sk.md_bytes,
            desc_chars: sk.desc_chars,
            reads30d: r30,
            reads14d: r14,
            reads_all: rall,
            sessions: *agg.skill_sessions.get(&sk.name).unwrap_or(&0),
        };
        if r30 <= max_cold_sk && sk.md_bytes >= cold_sk_min_bytes {
            cold_skills.push(row.clone());
        }
        skill_usage.push(row);
    }
    skill_usage.sort_by(|a, b| {
        b.reads30d
            .cmp(&a.reads30d)
            .then_with(|| b.reads_all.cmp(&a.reads_all))
            .then_with(|| a.name.cmp(&b.name))
    });

    let mut sub_usage = Vec::new();
    let mut cold_subagents = Vec::new();
    for p in &ws_ctx.subagent_presets {
        let c30 = *agg.sub_30d.get(p).unwrap_or(&0);
        let call = *agg.sub_all.get(p).unwrap_or(&0);
        let row = SubagentUsageRow {
            preset: p.clone(),
            calls30d: c30,
            calls_all: call,
            sessions: *agg.sub_sessions.get(p).unwrap_or(&0),
        };
        if c30 <= cold_sub_max && call <= cold_sub_max {
            cold_subagents.push(row.clone());
        }
        sub_usage.push(row);
    }
    sub_usage.sort_by(|a, b| {
        b.calls30d
            .cmp(&a.calls30d)
            .then_with(|| b.calls_all.cmp(&a.calls_all))
            .then_with(|| a.preset.cmp(&b.preset))
    });

    let mut cold_mcps = Vec::new();
    for m in &ws_ctx.mcp_servers {
        let ml = m.to_ascii_lowercase();
        let c30: usize = agg
            .mcp_30d
            .iter()
            .filter(|(k, _)| k.to_ascii_lowercase().contains(&ml))
            .map(|(_, v)| *v)
            .sum();
        let call: usize = agg
            .mcp_all
            .iter()
            .filter(|(k, _)| k.to_ascii_lowercase().contains(&ml))
            .map(|(_, v)| *v)
            .sum();
        if c30 <= cold_mcp_max {
            cold_mcps.push(ColdMcpRow {
                server: m.clone(),
                calls30d: c30,
                calls_all: call,
            });
        }
    }

    let total_rules_bytes = glob_ctx.total_global_rule_bytes + ws_ctx.agents_md_bytes;
    let total_rules_kb = round_n(total_rules_bytes as f64 / 1024.0, 2);
    let dup_count = ws_ctx.duplicate_runtime_plugins.len();
    let rules_healthy = dup_count == 0
        && glob_ctx.gemini_md_kb <= max_glob_kb
        && total_rules_kb <= max_tot_rules_kb
        && !glob_ctx.superpowers_enabled;

    let mut recs = Vec::new();
    if dup_count > 0 {
        recs.push(format!(
            "Detected {dup_count} workspace runtime plugin(s) duplicating rules/skills; prune runtime bundle."
        ));
    }
    if glob_ctx.gemini_md_kb > max_glob_kb {
        recs.push(format!(
            "Global GEMINI.md ({}KB) exceeds {max_glob_kb}KB budget.",
            glob_ctx.gemini_md_kb
        ));
    }
    if glob_ctx.superpowers_enabled {
        recs.push(
            "superpowers plugin still enabled globally (overlapping skills + SessionStart hook)."
                .to_owned(),
        );
    }
    if !cold_skills.is_empty() {
        let names: Vec<&str> = cold_skills
            .iter()
            .take(5)
            .map(|s| s.name.as_str())
            .collect();
        recs.push(format!(
            "Cold workspace skills (30d reads <= {max_cold_sk}): {}",
            names.join(", ")
        ));
    }
    if !cold_subagents.is_empty() {
        let names: Vec<&str> = cold_subagents
            .iter()
            .take(5)
            .map(|s| s.preset.as_str())
            .collect();
        recs.push(format!("Zero-hit SubAgent presets: {}", names.join(", ")));
    }
    if !cold_mcps.is_empty() {
        let names: Vec<&str> = cold_mcps.iter().map(|s| s.server.as_str()).collect();
        recs.push(format!("Idle workspace MCP servers: {}", names.join(", ")));
    }
    if glob_ctx.agy_fast_drift.drifted {
        recs.push(
            "Plugin baseline drifted (agy-fast or dev-memory eager/rules exceeded target); restore slim profile."
                .to_owned(),
        );
    }
    if !magpie_ctx.stale_mcp_dirs.is_empty() {
        let st: Vec<&str> = magpie_ctx
            .stale_mcp_dirs
            .iter()
            .take(6)
            .map(String::as_str)
            .collect();
        recs.push(format!(
            "Stale/disabled MCP schema caches present: {}",
            st.join(", ")
        ));
    }
    if !rtk_ctx.config_exists || rtk_ctx.active_filters == 0 {
        recs.push(
            "RTK config.toml or active filters.toml missing; restore tuned RTK rules.".to_owned(),
        );
    }
    if !rtk_ctx.leaks.is_empty() {
        let top_leak: Vec<String> = rtk_ctx
            .leaks
            .iter()
            .take(3)
            .map(|x| format!("{}({}K,{}%)", x.family, x.output_tokens / 1000, x.saved_pct))
            .collect();
        recs.push(format!(
            "RTK high-output low-savings leaks (30d): {}; route rg->batch_search, noisy checks->run_checks(compact), or add filters.toml.",
            top_leak.join(", ")
        ));
    }
    if let Some(ref wm) = sys_ctx.watermark {
        if wm != "GREEN" {
            recs.push(format!(
                "Auto-GC watermark={wm} (C={}GB, R={}GB); run safe GC IDs: {}",
                sys_ctx.c_free_gb.unwrap_or(0.0),
                sys_ctx.r_free_gb.unwrap_or(0.0),
                sys_ctx.safe_now_ids.join(",")
            ));
        } else if sys_ctx.safe_now_gb.unwrap_or(0.0) >= 1.0 {
            recs.push(format!(
                "Safe cleanable Auto-GC items available ({} GB): {}",
                sys_ctx.safe_now_gb.unwrap_or(0.0),
                sys_ctx.safe_now_ids.join(",")
            ));
        }
    }

    let ws_val = json!({
        "exists": ws_ctx.exists,
        "path": ws_ctx.path,
        "agentsMdBytes": ws_ctx.agents_md_bytes,
        "agentsMdKb": ws_ctx.agents_md_kb,
        "skillsCount": ws_ctx.skills_count,
        "skillsMdBytes": ws_ctx.skills_md_bytes,
        "skillsFrontmatterChars": ws_ctx.skills_frontmatter_chars,
        "subagentPresetsCount": ws_ctx.subagent_presets_count,
        "subagentPresets": ws_ctx.subagent_presets,
        "subagentMdBytes": ws_ctx.subagent_md_bytes,
        "duplicateRuntimePlugins": ws_ctx.duplicate_runtime_plugins,
        "mcpServers": ws_ctx.mcp_servers,
    });

    let report = ContextTelemetryReport {
        schema_version: CONTEXT_SCHEMA_VERSION,
        generated_at: Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        rolling_days,
        recent_days,
        parsed_fresh_transcripts: parsed_fresh,
        global: glob_ctx,
        rtk: rtk_ctx,
        magpie: magpie_ctx,
        system_sync: sys_ctx,
        workspace: ws_val,
        totals: json!({
            "alwaysOnRulesBytes": total_rules_bytes,
            "alwaysOnRulesKb": total_rules_kb,
            "duplicateRuntimePluginsCount": dup_count,
        }),
        telemetry: json!({
            "sessionsTotal": agg.sessions_total,
            "sessions30d": agg.sessions_30d,
            "steps30d": agg.steps_30d,
            "avgInputTokens30d": avg_in,
            "avgCacheReadTokens30d": avg_cache,
            "cacheHitRatioPct30d": hit_pct,
        }),
        skill_usage,
        subagent_usage: sub_usage,
        candidates: json!({
            "coldSkills": cold_skills,
            "coldSubagents": cold_subagents,
            "coldMcpServers": cold_mcps,
        }),
        rules_healthy,
        recommendations: recs,
    };

    write_atomic_utf8(
        &ctx_dir.join("context-analytics-latest.json"),
        &format!("{}\n", serde_json::to_string_pretty(&report)?),
    )?;
    Ok(report)
}

pub struct BuiltContextAudit {
    pub verdict: String,
    pub latest_json_path: PathBuf,
    pub latest_md_path: PathBuf,
    pub agent_summary_json: String,
    pub md_text: String,
}

/// Run T0 read-only context audit and produce `reports\context-audit-latest.{json,md}` (`Invoke-ContextAudit.ps1`).
pub fn invoke_context_audit(
    home: &Path,
    out_dir: &Path,
    main_dir: &Path,
    policy: &Policy,
    force_refresh: bool,
    op_id: &str,
) -> Result<BuiltContextAudit> {
    let ctx_json_path = out_dir
        .join("analytics")
        .join("context")
        .join("context-analytics-latest.json");
    let mut need_run = force_refresh || !ctx_json_path.is_file();
    if !need_run {
        if let Ok(mt) = std::fs::metadata(&ctx_json_path).and_then(|m| m.modified()) {
            let age_min = (Utc::now() - DateTime::<Utc>::from(mt)).num_seconds() as f64 / 60.0;
            if age_min > 15.0 {
                need_run = true;
            }
        } else {
            need_run = true;
        }
    }
    if need_run {
        let _ = build_context_analytics(home, out_dir, policy)?;
    }

    let raw = std::fs::read_to_string(&ctx_json_path)?;
    let rep: Value = serde_json::from_str(raw.strip_prefix('\u{FEFF}').unwrap_or(&raw))?;

    let t = &rep["totals"];
    let g = &rep["global"];
    let w = &rep["workspace"];
    let tel = &rep["telemetry"];
    let cand = &rep["candidates"];
    let rtk = &rep["rtk"];
    let mag = &rep["magpie"];
    let sys = &rep["systemSync"];
    let recs: Vec<String> = rep["recommendations"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(ToOwned::to_owned))
                .collect()
        })
        .unwrap_or_default();

    let empty_vec = Vec::new();
    let cold_sk = cand["coldSkills"].as_array().unwrap_or(&empty_vec);
    let cold_sb = cand["coldSubagents"].as_array().unwrap_or(&empty_vec);
    let cold_mc = cand["coldMcpServers"].as_array().unwrap_or(&empty_vec);
    let stale_mcp_count = mag["staleMcpDirs"].as_array().map_or(0, Vec::len);

    let rules_ok = val_bool(&rep, "rulesHealthy").unwrap_or(false);
    let rules_kb = val_f64(t, "alwaysOnRulesKb").unwrap_or(0.0);
    let glob_kb = val_f64(g, "geminiMdKb").unwrap_or(0.0);
    let dup_rt = val_i64(t, "duplicateRuntimePluginsCount").unwrap_or(0);
    let sup_en = val_bool(g, "superpowersEnabled").unwrap_or(false);

    let con01 = ContextConstraint {
        id: "CON-CTX-01".to_owned(),
        pass: rules_ok,
        sev: if rules_ok { "S0_INFO" } else { "S2_MEDIUM" }.to_owned(),
        tier: "T0_READONLY".to_owned(),
        detail: format!("alwaysOnRules={rules_kb}KB (globalGemini={glob_kb}KB), dupRuntime={dup_rt}, superpowers={sup_en}"),
    };

    let con02_pass = cold_sk.is_empty() && cold_sb.is_empty() && cold_mc.is_empty();
    let steps_30d = val_i64(tel, "steps30d").unwrap_or(0);
    let hit_pct = val_f64(tel, "cacheHitRatioPct30d").unwrap_or(0.0);
    let con02 = ContextConstraint {
        id: "CON-CTX-02".to_owned(),
        pass: con02_pass,
        sev: if con02_pass { "S0_INFO" } else { "S1_LOW" }.to_owned(),
        tier: "T0_READONLY".to_owned(),
        detail: format!(
            "steps30d={steps_30d}, cacheHit={hit_pct}%, coldSkills={}, coldSubagents={}, coldMcp={}",
            cold_sk.len(),
            cold_sb.len(),
            cold_mc.len()
        ),
    };

    let drift = &g["agyFastDrift"];
    let drifted = val_bool(drift, "drifted").unwrap_or(true);
    let rtk_cfg_ok = val_bool(rtk, "configExists").unwrap_or(false);
    let rtk_flt = val_i64(rtk, "activeFilters").unwrap_or(0);
    let rtk_all_pct = val_f64(rtk, "allTimeSavedPct").unwrap_or(0.0);
    let rtk_30_pct = val_f64(rtk, "savedPct30d").unwrap_or(0.0);
    let rtk_7_pct = val_f64(rtk, "savedPct7d");
    let con03_pass = drift.is_object()
        && !drifted
        && rtk.is_object()
        && rtk_cfg_ok
        && rtk_flt > 0
        && stale_mcp_count == 0;
    let con03 = ContextConstraint {
        id: "CON-CTX-03".to_owned(),
        pass: con03_pass,
        sev: if con03_pass { "S0_INFO" } else { "S2_MEDIUM" }.to_owned(),
        tier: "T0_READONLY".to_owned(),
        detail: format!(
            "drifted={drifted} (agyB={},dmB={}), staleMcp={stale_mcp_count}, rtkCfg={rtk_cfg_ok}, rtkFlt={rtk_flt}, rtkAllSaved={rtk_all_pct}% (30d={rtk_30_pct}%,7d={}%)",
            val_i64(drift, "ruleBytes").unwrap_or(0),
            val_i64(drift, "devmemRuleBytes").unwrap_or(0),
            rtk_7_pct.map_or_else(|| "null".to_owned(), |v| v.to_string())
        ),
    };

    let ag_present = val_bool(sys, "autogcPresent").unwrap_or(false);
    let wm_str = val_str(sys, "watermark");
    let warn_err_24h = val_i64(sys, "auditWarnErr24h").unwrap_or(0);
    let wm_ok = !sys.is_object() || !ag_present || wm_str.as_deref() == Some("GREEN");
    let sys_ok = wm_ok && (!sys.is_object() || warn_err_24h == 0);
    let con04 = ContextConstraint {
        id: "CON-CTX-04".to_owned(),
        pass: sys_ok,
        sev: if sys_ok { "S0_INFO" } else { "S1_LOW" }.to_owned(),
        tier: "T0_READONLY".to_owned(),
        detail: if sys.is_object() && ag_present {
            format!(
                "wm={}, C={}GB, R={}GB, safeGC={}GB, audit={}, warnErr24h={warn_err_24h}",
                wm_str.as_deref().unwrap_or("UNKNOWN"),
                val_f64(sys, "cFreeGb").unwrap_or(0.0),
                val_f64(sys, "rFreeGb").unwrap_or(0.0),
                val_f64(sys, "safeNowGb").unwrap_or(0.0),
                val_str(sys, "auditVerdict").as_deref().unwrap_or("UNKNOWN")
            )
        } else {
            "systemSync=unavailable".to_owned()
        },
    };

    let verdict = if !con01.pass || !con03.pass {
        "ATTENTION"
    } else if !con02.pass || !con04.pass {
        "ADVISORY"
    } else {
        "HEALTHY"
    }
    .to_owned();

    let gen_at = val_str(&rep, "generatedAt")
        .unwrap_or_else(|| Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string());
    let top_skills_30d: Vec<Value> = rep["skillUsage"]
        .as_array()
        .map(|a| a.iter().take(8).cloned().collect())
        .unwrap_or_default();

    let compact = json!({
        "schemaVersion": 4,
        "generatedAt": gen_at,
        "verdict": verdict,
        "constraints": [con01, con02, con03, con04],
        "totals": t,
        "global": g,
        "rtk": rtk,
        "magpie": mag,
        "systemSync": sys,
        "workspace": w,
        "telemetry": tel,
        "candidates": cand,
        "topSkills30d": top_skills_30d,
        "subagentUsage": rep["subagentUsage"],
        "recommendations": recs,
    });

    let rep_dir = out_dir.join("reports");
    if !rep_dir.exists() {
        std::fs::create_dir_all(&rep_dir)?;
    }
    let latest_json_path = rep_dir.join("context-audit-latest.json");
    let latest_md_path = rep_dir.join("context-audit-latest.md");
    write_atomic_utf8(&latest_json_path, &serde_json::to_string(&compact)?)?;

    // Bounded 90-row trend history
    let ctx_hist_path = rep_dir.join("context-history.jsonl");
    let hist_row = serde_json::to_string(&json!({
        "ts": gen_at,
        "verdict": verdict,
        "rulesKb": rules_kb,
        "cacheHitPct30d": hit_pct,
        "rtkAllSavedPct": rtk_all_pct,
        "rtkSavedPct30d": rtk_30_pct,
        "staleMcp": stale_mcp_count,
        "cFreeGb": val_f64(sys, "cFreeGb"),
        "rFreeGb": val_f64(sys, "rFreeGb"),
        "safeGcGb": val_f64(sys, "safeNowGb"),
    }))?;
    let mut h_list: Vec<String> = std::fs::read_to_string(&ctx_hist_path)
        .unwrap_or_default()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(ToOwned::to_owned)
        .collect();
    let mut replaced = false;
    if let (Some(last_line), Some(gen_dt)) = (h_list.last(), parse_utc_flex(&gen_at)) {
        if let Ok(last_v) = serde_json::from_str::<Value>(last_line) {
            if val_str(&last_v, "verdict").as_deref() == Some(verdict.as_str()) {
                if let Some(lts) = val_str(&last_v, "ts").and_then(|s| parse_utc_flex(&s)) {
                    if (gen_dt - lts).num_seconds() < 600 {
                        if let Some(slot) = h_list.last_mut() {
                            *slot = hist_row.clone();
                            replaced = true;
                        }
                    }
                }
            }
        }
    }
    if !replaced {
        h_list.push(hist_row);
    }
    if h_list.len() > 90 {
        h_list = h_list.split_off(h_list.len() - 90);
    }
    let _ = write_atomic_utf8(&ctx_hist_path, &format!("{}\n", h_list.join("\n")));

    let mut md = vec![
        "# 上下文占用、命中率与冷门淘汰巡检报告 (T0 只读 · UTC)".to_owned(),
        format!(
            "- 生成时间：{gen_at} ｜ 状态：**{verdict}** ｜ 新增解析转录：{} 份（全量 {} 份）",
            val_i64(&rep, "parsedFreshTranscripts").unwrap_or(0),
            val_i64(tel, "sessionsTotal").unwrap_or(0)
        ),
        format!(
            "- **常驻规则基线 (`CON-CTX-01`: {})**：合计 **{} KB**（全局 `GEMINI.md`={} KB, 工作区 `AGENTS.md`={} KB）｜ 运行时重复插件={} ｜ `superpowers`={}",
            con01.pass, rules_kb, glob_kb, val_f64(w, "agentsMdKb").unwrap_or(0.0), dup_rt, sup_en
        ),
        format!(
            "- **工作区资产规模**：Skills=**{}**（索引 ~{} chars, 正文 {} KB）｜ SubAgents=**{}**（{} KB）｜ 活跃插件 MCP={}",
            val_i64(w, "skillsCount").unwrap_or(0),
            val_i64(w, "skillsFrontmatterChars").unwrap_or(0),
            round_n(val_f64(w, "skillsMdBytes").unwrap_or(0.0) / 1024.0, 1),
            val_i64(w, "subagentPresetsCount").unwrap_or(0),
            round_n(val_f64(w, "subagentMdBytes").unwrap_or(0.0) / 1024.0, 1),
            w["mcpServers"].as_array().map_or(0, Vec::len)
        ),
        format!(
            "- **30 天推理缓存与命中 (`CON-CTX-02`)**：推理步={} ｜ 均 `input={}` ｜ 均 `cache_read={}`（命中率 **{}%**）",
            steps_30d,
            val_i64(tel, "avgInputTokens30d").unwrap_or(0),
            val_i64(tel, "avgCacheReadTokens30d").unwrap_or(0),
            hit_pct
        ),
    ];
    if rtk.is_object() {
        let bili_folds = mag
            .get("biliSaved")
            .and_then(|b| val_i64(b, "folds"))
            .unwrap_or(0);
        let bili_txt = if bili_folds > 0 {
            format!(" ｜ Magpie Bili folds={bili_folds}")
        } else {
            String::new()
        };
        md.push(format!(
            "- **插件与 RTK/Magpie 联动 (`CON-CTX-03`: {})**：`agy-fast`={}B / `dev-memory`={}B ｜ 废弃 MCP={stale_mcp_count} ｜ `rtk` 全量省 **{}** tok (**{rtk_all_pct}%**, oversized={}), 30d=**{rtk_30_pct}%**, 7d=**{}%**, recall={}%{bili_txt}",
            con03.pass,
            val_i64(drift, "ruleBytes").unwrap_or(0),
            val_i64(drift, "devmemRuleBytes").unwrap_or(0),
            val_i64(rtk, "allTimeSavedTokens").unwrap_or(0),
            val_i64(rtk, "oversizedExcluded").unwrap_or(0),
            rtk_7_pct.map_or_else(|| "n/a".to_owned(), |v| v.to_string()),
            val_f64(rtk, "recallRatePct").unwrap_or(0.0)
        ));
    }
    if sys.is_object() && (ag_present || val_bool(sys, "auditPresent").unwrap_or(false)) {
        let safe_ids = crate::charts::val_str_arr(sys, "safeNowIds").join(",");
        md.push(format!(
            "- **系统与磁盘 GC 协同 (`CON-CTX-04`: {})**：水位=**{}** (C可用={}GB, R可用={}GB) ｜ 可直清GC=**{} GB** [{safe_ids}] ｜ 系统巡检={} ({}), 24h WARN/ERR={warn_err_24h}",
            con04.pass,
            wm_str.as_deref().unwrap_or("UNKNOWN"),
            val_f64(sys, "cFreeGb").unwrap_or(0.0),
            val_f64(sys, "rFreeGb").unwrap_or(0.0),
            val_f64(sys, "safeNowGb").unwrap_or(0.0),
            val_str(sys, "auditVerdict").as_deref().unwrap_or("UNKNOWN"),
            val_str(sys, "auditScope").as_deref().unwrap_or("")
        ));
    }
    if !recs.is_empty() {
        md.push(String::new());
        md.push("## 自动识别的优化与淘汰候选".to_owned());
        for r in &recs {
            md.push(format!("- {r}"));
        }
    }
    md.push(String::new());
    md.push("## 工作区技能近 30 天真实读取排行 (Top 8 & Bottom 5)".to_owned());
    let sk_arr = rep["skillUsage"].as_array().cloned().unwrap_or_default();
    for sk in sk_arr.iter().take(8) {
        md.push(format!(
            "- `{}`: 30d={}, all={}, sessions={}, size={}B",
            val_str(sk, "name").unwrap_or_default(),
            val_i64(sk, "reads30d").unwrap_or(0),
            val_i64(sk, "readsAll").unwrap_or(0),
            val_i64(sk, "sessions").unwrap_or(0),
            val_i64(sk, "mdBytes").unwrap_or(0)
        ));
    }
    let mut bot_sk = sk_arr;
    bot_sk.sort_by(|a, b| {
        val_i64(a, "reads30d")
            .unwrap_or(0)
            .cmp(&val_i64(b, "reads30d").unwrap_or(0))
            .then_with(|| {
                val_i64(a, "readsAll")
                    .unwrap_or(0)
                    .cmp(&val_i64(b, "readsAll").unwrap_or(0))
            })
            .then_with(|| val_str(a, "name").cmp(&val_str(b, "name")))
    });
    if !bot_sk.is_empty() {
        let b_txt: Vec<String> = bot_sk
            .iter()
            .take(5)
            .map(|s| {
                format!(
                    "`{}`({})",
                    val_str(s, "name").unwrap_or_default(),
                    val_i64(s, "reads30d").unwrap_or(0)
                )
            })
            .collect();
        md.push(format!("- **最低频 5 项**: {}", b_txt.join(", ")));
    }
    md.push(String::new());
    md.push("## SubAgent 预置真实分派统计".to_owned());
    if let Some(subs) = rep["subagentUsage"].as_array() {
        for sb in subs {
            md.push(format!(
                "- `{}`: 30d={}, all={}, sessions={}",
                val_str(sb, "preset").unwrap_or_default(),
                val_i64(sb, "calls30d").unwrap_or(0),
                val_i64(sb, "callsAll").unwrap_or(0),
                val_i64(sb, "sessions").unwrap_or(0)
            ));
        }
    }
    let md_text = format!("{}\n", md.join("\n"));
    write_atomic_utf8(&latest_md_path, &md_text)?;

    let evt_lvl = if !con01.pass || !con03.pass {
        LogLevel::Warn
    } else {
        LogLevel::Info
    };
    let evt_msg = format!("verdict={verdict} rules={rules_kb}KB cacheHit={hit_pct}% staleMcp={stale_mcp_count} rtk30d={rtk_30_pct}% rtkAll={rtk_all_pct}%");
    let evt_data = json!({
        "verdict": verdict, "rulesKb": rules_kb, "cacheHitPct30d": hit_pct,
        "staleMcpCount": stale_mcp_count, "rtkSavedPct30d": rtk_30_pct,
        "rtkAllSavedPct": rtk_all_pct, "rtkAllSavedTok": val_i64(rtk, "allTimeSavedTokens").unwrap_or(0),
    });
    let _ = write_maint_event(MaintEvent {
        out_dir: Some(out_dir),
        main_dir,
        component: "context-audit",
        event: "context_audit_done",
        message: &evt_msg,
        level: evt_lvl,
        op_id,
        data: Some(&evt_data),
    });

    let cold_sk_names: Vec<String> = cold_sk.iter().filter_map(|s| val_str(s, "name")).collect();
    let cold_sb_names: Vec<String> = cold_sb
        .iter()
        .filter_map(|s| val_str(s, "preset"))
        .collect();
    let cold_mc_names: Vec<String> = cold_mc
        .iter()
        .filter_map(|s| val_str(s, "server"))
        .collect();
    let agent_summary_json = serde_json::to_string(&json!({
        "verdict": verdict,
        "generatedAt": gen_at,
        "alwaysOnRulesKb": rules_kb,
        "dupRuntime": dup_rt,
        "skillsCount": val_i64(w, "skillsCount").unwrap_or(0),
        "frontmatterChars": val_i64(w, "skillsFrontmatterChars").unwrap_or(0),
        "subagentPresets": val_i64(w, "subagentPresetsCount").unwrap_or(0),
        "cacheHitPct30d": hit_pct,
        "staleMcpCount": stale_mcp_count,
        "rtkAllSavedPct": rtk_all_pct,
        "rtkSavedPct30d": rtk_30_pct,
        "watermark": wm_str,
        "cFreeGb": val_f64(sys, "cFreeGb"),
        "rFreeGb": val_f64(sys, "rFreeGb"),
        "safeGcGb": val_f64(sys, "safeNowGb"),
        "coldSkills": cold_sk_names,
        "coldSubagents": cold_sb_names,
        "coldMcpServers": cold_mc_names,
        "recommendations": recs,
        "reportMd": latest_md_path.display().to_string(),
    }))?;

    Ok(BuiltContextAudit {
        verdict,
        latest_json_path,
        latest_md_path,
        agent_summary_json,
        md_text,
    })
}
