use super::probes::{
    audit_global_and_magpie_single_pass, audit_system_and_gc_state, audit_workspace_context,
    expand_home_path, DupPluginEntry, GlobalContextAudit, MagpieMcpAudit, SystemSyncAudit,
    CONTEXT_SCHEMA_VERSION,
};
use super::rtk::{audit_rtk_leaks_with_cfg, RtkLeaksAudit};
use super::transcript::collect_transcript_telemetry;
use maint_core::config::Policy;
use maint_core::error::Result;
use maint_core::math::round_n;
use maint_core::sync::write_atomic_utf8;
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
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

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct SubagentUsageRow {
    pub preset: String,
    pub calls30d: usize,
    #[serde(rename = "callsAll")]
    pub calls_all: usize,
    pub sessions: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ColdMcpRow {
    pub server: String,
    pub calls30d: usize,
    #[serde(rename = "callsAll")]
    pub calls_all: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ContextConstraint {
    pub id: String,
    pub pass: bool,
    pub sev: String,
    pub tier: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct WorkspaceSummary {
    pub exists: bool,
    pub path: String,
    #[serde(rename = "agentsMdBytes")]
    pub agents_md_bytes: u64,
    #[serde(rename = "agentsMdKb")]
    pub agents_md_kb: f64,
    #[serde(rename = "skillsCount")]
    pub skills_count: usize,
    #[serde(rename = "skillsMdBytes")]
    pub skills_md_bytes: u64,
    #[serde(rename = "skillsFrontmatterChars")]
    pub skills_frontmatter_chars: usize,
    #[serde(rename = "subagentPresetsCount")]
    pub subagent_presets_count: usize,
    #[serde(rename = "subagentPresets")]
    pub subagent_presets: Vec<String>,
    #[serde(rename = "subagentMdBytes")]
    pub subagent_md_bytes: u64,
    #[serde(rename = "duplicateRuntimePlugins")]
    pub duplicate_runtime_plugins: Vec<DupPluginEntry>,
    #[serde(rename = "mcpServers")]
    pub mcp_servers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ContextTotals {
    #[serde(rename = "alwaysOnRulesBytes")]
    pub always_on_rules_bytes: u64,
    #[serde(rename = "alwaysOnRulesKb")]
    pub always_on_rules_kb: f64,
    #[serde(rename = "duplicateRuntimePluginsCount")]
    pub duplicate_runtime_plugins_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct TelemetryMetrics {
    #[serde(rename = "sessionsTotal")]
    pub sessions_total: usize,
    #[serde(rename = "sessions30d")]
    pub sessions_30d: usize,
    #[serde(rename = "steps30d")]
    pub steps_30d: usize,
    #[serde(rename = "avgInputTokens30d")]
    pub avg_input_tokens_30d: i64,
    #[serde(rename = "avgCacheReadTokens30d")]
    pub avg_cache_read_tokens_30d: i64,
    #[serde(rename = "cacheHitRatioPct30d")]
    pub cache_hit_ratio_pct_30d: f64,
    #[serde(rename = "batchToolCalls30d")]
    pub batch_tool_calls_30d: usize,
    #[serde(rename = "batchToolLogicalOps30d")]
    pub batch_tool_logical_ops_30d: usize,
    #[serde(rename = "batchToolCliCalls30d")]
    pub batch_tool_cli_calls_30d: usize,
    #[serde(rename = "batchToolAvgPack30d")]
    pub batch_tool_avg_pack_30d: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct ContextCandidates {
    #[serde(rename = "coldSkills")]
    pub cold_skills: Vec<SkillUsageRow>,
    #[serde(rename = "coldSubagents")]
    pub cold_subagents: Vec<SubagentUsageRow>,
    #[serde(rename = "coldMcpServers")]
    pub cold_mcp_servers: Vec<ColdMcpRow>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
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
    pub workspace: WorkspaceSummary,
    pub totals: ContextTotals,
    pub telemetry: TelemetryMetrics,
    #[serde(rename = "skillUsage")]
    pub skill_usage: Vec<SkillUsageRow>,
    #[serde(rename = "subagentUsage")]
    pub subagent_usage: Vec<SubagentUsageRow>,
    pub candidates: ContextCandidates,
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
    build_context_analytics_for_main_dir(home, out_dir, None, policy)
}

/// Generate `analytics\context\context-analytics-latest.json` using explicit `main_dir` for catalog overlays.
pub fn build_context_analytics_for_main_dir(
    home: &Path,
    out_dir: &Path,
    main_dir: Option<&Path>,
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
    let effective_adapters = crate::discovery::resolve_effective_adapters_for_home(
        Some(policy),
        home,
        &roam_app,
        main_dir,
    );
    let (glob_ctx, magpie_ctx) =
        audit_global_and_magpie_single_pass(home, main_dir, cg, &effective_adapters);
    let ws_ctx = audit_workspace_context(&ws_root);
    let rtk_ctx = audit_rtk_leaks_with_cfg(rolling_days, cg);
    let sys_ctx = audit_system_and_gc_state(out_dir);

    let op = maint_core::OutPaths::new(out_dir);
    let cache_path = op.context_cache();
    let (agg, parsed_fresh) = collect_transcript_telemetry(
        home,
        &effective_adapters,
        &cache_path,
        rolling_days,
        recent_days,
        &cg.tracked_batch_tools,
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
        let st = agg.skill_stats(&sk.name);
        let row = SkillUsageRow {
            name: sk.name.clone(),
            md_bytes: sk.md_bytes,
            desc_chars: sk.desc_chars,
            reads30d: st.r30d,
            reads14d: st.r14d,
            reads_all: st.all,
            sessions: st.sessions,
        };
        if st.r30d <= max_cold_sk && sk.md_bytes >= cold_sk_min_bytes {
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
        let st = agg.sub_stats(p);
        let row = SubagentUsageRow {
            preset: p.clone(),
            calls30d: st.r30d,
            calls_all: st.all,
            sessions: st.sessions,
        };
        if st.r30d <= cold_sub_max && st.all <= cold_sub_max {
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
        let (c30, call) = agg.sum_mcp_matching(&ml);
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
        && glob_ctx.global_rules_kb <= max_glob_kb
        && total_rules_kb <= max_tot_rules_kb
        && glob_ctx.forbidden_plugins_enabled.is_empty();

    let mut recs = Vec::new();
    if dup_count > 0 {
        recs.push(format!(
            "Detected {dup_count} workspace runtime plugin(s) duplicating rules/skills; prune runtime bundle."
        ));
    }
    if glob_ctx.global_rules_kb > max_glob_kb {
        recs.push(format!(
            "Global context rules ({}KB) exceeds {max_glob_kb}KB budget.",
            glob_ctx.global_rules_kb
        ));
    }
    if !glob_ctx.forbidden_plugins_enabled.is_empty() {
        recs.push(format!(
            "Forbidden plugin(s) still enabled globally: {}.",
            glob_ctx.forbidden_plugins_enabled.join(", ")
        ));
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
    if glob_ctx.plugin_drift.drifted {
        recs.push(
            "Monitored plugin baseline drifted (eager tools or rule bytes exceeded target); restore slim profile."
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

    let batch_tool_avg_pack_30d = if agg.batch_tool_calls_30d > 0 {
        round_n(
            agg.batch_tool_ops_30d as f64 / agg.batch_tool_calls_30d as f64,
            2,
        )
    } else {
        0.0
    };
    let workspace = WorkspaceSummary {
        exists: ws_ctx.exists,
        path: ws_ctx.path,
        agents_md_bytes: ws_ctx.agents_md_bytes,
        agents_md_kb: ws_ctx.agents_md_kb,
        skills_count: ws_ctx.skills_count,
        skills_md_bytes: ws_ctx.skills_md_bytes,
        skills_frontmatter_chars: ws_ctx.skills_frontmatter_chars,
        subagent_presets_count: ws_ctx.subagent_presets_count,
        subagent_presets: ws_ctx.subagent_presets,
        subagent_md_bytes: ws_ctx.subagent_md_bytes,
        duplicate_runtime_plugins: ws_ctx.duplicate_runtime_plugins,
        mcp_servers: ws_ctx.mcp_servers,
    };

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
        workspace,
        totals: ContextTotals {
            always_on_rules_bytes: total_rules_bytes,
            always_on_rules_kb: total_rules_kb,
            duplicate_runtime_plugins_count: dup_count,
        },
        telemetry: TelemetryMetrics {
            sessions_total: agg.sessions_total,
            sessions_30d: agg.sessions_30d,
            steps_30d: agg.steps_30d,
            avg_input_tokens_30d: avg_in,
            avg_cache_read_tokens_30d: avg_cache,
            cache_hit_ratio_pct_30d: hit_pct,
            batch_tool_calls_30d: agg.batch_tool_calls_30d,
            batch_tool_logical_ops_30d: agg.batch_tool_ops_30d,
            batch_tool_cli_calls_30d: agg.batch_tool_cli_30d,
            batch_tool_avg_pack_30d,
        },
        skill_usage,
        subagent_usage: sub_usage,
        candidates: ContextCandidates {
            cold_skills,
            cold_subagents,
            cold_mcp_servers: cold_mcps,
        },
        rules_healthy,
        recommendations: recs,
    };

    write_atomic_utf8(
        &op.context_analytics_latest(),
        &format!("{}\n", maint_core::to_pretty_json(&report)?),
    )?;
    Ok(report)
}
