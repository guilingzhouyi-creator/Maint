use super::probes::{
    audit_global_context_with_cfg, audit_magpie_and_mcp_with_cfg, audit_system_and_gc_state,
    audit_workspace_context, expand_home_path, GlobalContextAudit, MagpieMcpAudit, SystemSyncAudit,
    CONTEXT_SCHEMA_VERSION,
};
use super::rtk::{audit_rtk_leaks_with_cfg, RtkLeaksAudit};
use super::transcript::collect_transcript_telemetry;
use maint_core::config::Policy;
use maint_core::error::Result;
use maint_core::math::round_n;
use maint_core::sync::write_atomic_utf8;
use serde::Serialize;
use serde_json::{json, Value};
use std::path::Path;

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

    let ws_root = if !cg.primary_workspace.trim().is_empty() {
        expand_home_path(cg.primary_workspace.trim(), home)
    } else {
        policy
            .code_roots
            .iter()
            .map(|r| expand_home_path(r, home))
            .find(|p| p.is_dir())
            .unwrap_or_default()
    };
    let roam_app = std::env::var("APPDATA")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|_| home.join("AppData").join("Roaming"));
    let effective_adapters =
        crate::discovery::resolve_effective_adapters_for_home(Some(policy), home, &roam_app, None);
    let glob_ctx = audit_global_context_with_cfg(home, cg);
    let ws_ctx = audit_workspace_context(&ws_root);
    let rtk_ctx = audit_rtk_leaks_with_cfg(rolling_days, cg);
    let magpie_ctx = audit_magpie_and_mcp_with_cfg(home, cg, &effective_adapters);
    let sys_ctx = audit_system_and_gc_state(out_dir);

    let op = maint_core::OutPaths::new(out_dir);
    let cache_path = op.context_cache();
    let (agg, parsed_fresh) =
        collect_transcript_telemetry(home, policy, &cache_path, rolling_days, recent_days);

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
    if cg.rtk_audit_enabled {
        if !rtk_ctx.config_exists || rtk_ctx.active_filters == 0 {
            recs.push(
                "RTK config.toml or active filters.toml missing; restore tuned RTK rules."
                    .to_owned(),
            );
        } else if !rtk_ctx.filters_trusted {
            recs.push(
                "RTK filters.toml is untrusted in trusted_filters.json (0 custom filters active); run 'rtk trust --yes'."
                    .to_owned(),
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
    }
    if let Some(ref wm) = sys_ctx.watermark {
        if wm != "GREEN" {
            recs.push(format!(
                "Auto-GC watermark={wm} (Sys={}GB, Dev={}GB); run safe GC IDs: {}",
                sys_ctx.system_free_gb.unwrap_or(0.0),
                sys_ctx.dev_free_gb.unwrap_or(0.0),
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
        generated_at: maint_core::now_iso_utc(),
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
            "agyFastCalls30d": agg.agy_fast_calls_30d,
            "agyFastLogicalOps30d": agg.agy_fast_ops_30d,
            "agyFastCliCalls30d": agg.agy_fast_cli_30d,
            "agyFastAvgPack30d": if agg.agy_fast_calls_30d > 0 {
                round_n(agg.agy_fast_ops_30d as f64 / agg.agy_fast_calls_30d as f64, 2)
            } else {
                0.0
            },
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
        &op.context_analytics_latest(),
        &format!("{}\n", serde_json::to_string_pretty(&report)?),
    )?;
    Ok(report)
}
