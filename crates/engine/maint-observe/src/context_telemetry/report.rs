use super::cli_filter_audit::CliFilterAudit;
use super::orchestrator::build_context_analytics_for_main_dir;
use super::orchestrator_types::{
    ContextCandidates, ContextConstraint, ContextTelemetryReport, ContextTotals, SkillUsageRow,
    SubagentUsageRow, TelemetryMetrics, WorkspaceSummary,
};
use super::probes::{GatewayMcpAudit, GlobalContextAudit, SystemSyncAudit};
use maint_core::config::{AccessTier, Policy};
use maint_core::error::Result;
use maint_core::{Severity, UtcTimestamp};
use serde::Serialize;
use std::path::Path;

pub struct BuiltContextAudit {
    pub verdict: String,
    pub report: ContextTelemetryReport,
    pub constraints: [ContextConstraint; 4],
    pub compact_json: String,
    pub agent_summary_json: String,
}

#[derive(Serialize)]
struct ContextAuditCompact<'a> {
    #[serde(rename = "schemaVersion")]
    schema_version: u32,
    #[serde(rename = "generatedAt")]
    generated_at: &'a str,
    verdict: &'a str,
    constraints: [&'a ContextConstraint; 4],
    totals: &'a ContextTotals,
    global: &'a GlobalContextAudit,
    #[serde(rename = "cliFilter")]
    cli_filter: &'a CliFilterAudit,
    gateway: &'a GatewayMcpAudit,
    #[serde(rename = "systemSync")]
    system_sync: &'a SystemSyncAudit,
    workspace: &'a WorkspaceSummary,
    telemetry: &'a TelemetryMetrics,
    candidates: &'a ContextCandidates,
    #[serde(rename = "topSkills30d")]
    top_skills_30d: &'a [SkillUsageRow],
    #[serde(rename = "subagentUsage")]
    subagent_usage: &'a [SubagentUsageRow],
    recommendations: &'a [String],
}

/// Pure read-only headless context audit returning structured DTOs (zero disk writes, zero Markdown).
pub fn invoke_context_audit(
    home: &Path,
    out_dir: &Path,
    main_dir: &Path,
    policy: &Policy,
    force_refresh: bool,
) -> Result<BuiltContextAudit> {
    let op = maint_core::OutPaths::new(out_dir);
    let ctx_json_path = op.context_analytics_latest();
    let mut need_run = force_refresh || !ctx_json_path.is_file();
    if !need_run {
        if let Ok(mt) = std::fs::metadata(&ctx_json_path).and_then(|m| m.modified()) {
            let age_min =
                (UtcTimestamp::now() - UtcTimestamp::from(mt)).num_seconds() as f64 / 60.0;
            if age_min > 15.0 {
                need_run = true;
            }
        } else {
            need_run = true;
        }
    }
    let rep: ContextTelemetryReport = if need_run {
        build_context_analytics_for_main_dir(home, out_dir, Some(main_dir), policy)?
    } else {
        maint_core::read_json_no_bom(&ctx_json_path)?
    };

    let t = &rep.totals;
    let g = &rep.global;
    let w = &rep.workspace;
    let tel = &rep.telemetry;
    let cand = &rep.candidates;
    let cli_flt = &rep.cli_filter;
    let gw = &rep.gateway;
    let sys = &rep.system_sync;
    let stale_mcp_count = gw.stale_mcp_dirs.len();

    let rules_ok = rep.rules_healthy;
    let rules_kb = t.always_on_rules_kb;
    let glob_kb = g.global_rules_kb;
    let dup_rt = t.duplicate_runtime_plugins_count;
    let forb_cnt = g.forbidden_plugins_enabled.len();

    let con01 = ContextConstraint {
        id: "context.rules_bounded".to_owned(),
        pass: rules_ok,
        severity: if rules_ok {
            Severity::Info
        } else {
            Severity::Medium
        }
        .as_str()
        .to_owned(),
        tier: AccessTier::ReadOnly.as_str().to_owned(),
        detail: format!(
            "alwaysOnRules={rules_kb}KiB (globalRules={glob_kb}KiB), dupRuntime={dup_rt}, forbiddenPlugins={forb_cnt}"
        ),
    };

    let steps_30d = tel.steps_30d;
    let hit_pct = tel.cache_hit_ratio_pct_30d;
    let has_telemetry = steps_30d > 0;
    let con02_pass = !has_telemetry
        || (cand.cold_skills.is_empty()
            && cand.cold_subagents.is_empty()
            && cand.cold_mcp_servers.is_empty());
    let con02 = ContextConstraint {
        id: "context.cache_hit_trend".to_owned(),
        pass: con02_pass,
        severity: if con02_pass {
            Severity::Info
        } else {
            Severity::Low
        }
        .as_str()
        .to_owned(),
        tier: AccessTier::ReadOnly.as_str().to_owned(),
        detail: if has_telemetry {
            format!(
                "steps30d={steps_30d}, cacheHit={hit_pct}%, coldSkills={}, coldSubagents={}, coldMcp={}",
                cand.cold_skills.len(),
                cand.cold_subagents.len(),
                cand.cold_mcp_servers.len()
            )
        } else {
            "steps30d=0 (insufficient_data), cacheHit=n/a, coldSkills=n/a, coldSubagents=n/a, coldMcp=n/a"
                .to_owned()
        },
    };

    let drift = &g.plugin_drift;
    let monitored_installed = !drift.plugins.is_empty();
    let drifted = if monitored_installed {
        drift.drifted
    } else {
        false
    };
    let monitored_rule_bytes: u64 = drift.plugins.iter().map(|p| p.rule_bytes).sum();
    let cli_flt_enabled = policy.context_governance.cli_filter_audit_enabled
        && !policy
            .context_governance
            .cli_filter_config_dir
            .trim()
            .is_empty();
    let cli_flt_cfg_ok = cli_flt.config_exists;
    let cli_flt_cnt = cli_flt.active_filters;
    let cli_flt_trusted = cli_flt.filters_trusted;
    let cli_flt_all_pct = cli_flt.all_time_saved_pct;
    let cli_flt_30_pct = cli_flt.saved_pct_30d;
    let cli_flt_7_pct = cli_flt.saved_pct_7d;
    let cli_flt_ok = !cli_flt_enabled || (cli_flt_cfg_ok && cli_flt_cnt > 0 && cli_flt_trusted);
    let con03_pass = !drifted && stale_mcp_count == 0 && cli_flt_ok;
    let con03 = ContextConstraint {
        id: "context.plugins_and_filters".to_owned(),
        pass: con03_pass,
        severity: if con03_pass {
            Severity::Info
        } else {
            Severity::Medium
        }
        .as_str()
        .to_owned(),
        tier: AccessTier::ReadOnly.as_str().to_owned(),
        detail: if cli_flt_enabled {
            format!(
                "drifted={drifted} (monitoredB={monitored_rule_bytes}, plugins={}), staleMcp={stale_mcp_count}, cliFilterCfg={cli_flt_cfg_ok}, cliFilters={cli_flt_cnt} (trusted={cli_flt_trusted}), cliFilterAllSaved={cli_flt_all_pct}% (30d={cli_flt_30_pct}%,7d={})",
                drift.plugins.len(),
                cli_flt_7_pct.map_or_else(|| "null".to_owned(), |v| v.to_string())
            )
        } else {
            format!(
                "drifted={drifted} (monitoredB={monitored_rule_bytes}, plugins={}), staleMcp={stale_mcp_count}, cliFilterAudit=disabled",
                drift.plugins.len(),
            )
        },
    };

    let ag_present = sys.autogc_present;
    let wm_str = sys.watermark.as_deref();
    let warn_err_24h = sys.audit_warn_err_24h.unwrap_or(0);
    let wm_ok = !ag_present || wm_str == Some("GREEN");
    let sys_ok = wm_ok && warn_err_24h == 0;
    let con04 = ContextConstraint {
        id: "context.storage_coordination".to_owned(),
        pass: sys_ok,
        severity: if sys_ok {
            Severity::Info
        } else {
            Severity::Low
        }
        .as_str()
        .to_owned(),
        tier: AccessTier::ReadOnly.as_str().to_owned(),
        detail: if ag_present {
            format!(
                "wm={}, System={}GiB, Dev={}GiB, safeReclaim={}GiB, audit={}, warnErr24h={warn_err_24h}",
                wm_str.unwrap_or("UNKNOWN"),
                sys.system_free_gb.unwrap_or(0.0),
                sys.dev_free_gb.unwrap_or(0.0),
                sys.safe_now_gb.unwrap_or(0.0),
                sys.audit_verdict.as_deref().unwrap_or("UNKNOWN")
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

    let gen_at = if rep.generated_at.trim().is_empty() {
        maint_core::now_iso_utc()
    } else {
        rep.generated_at.clone()
    };
    let top_n = rep.skill_usage.len().min(8);
    let compact_json = serde_json::to_string(&ContextAuditCompact {
        schema_version: super::probes::CONTEXT_SCHEMA_VERSION,
        generated_at: &gen_at,
        verdict: &verdict,
        constraints: [&con01, &con02, &con03, &con04],
        totals: t,
        global: g,
        cli_filter: cli_flt,
        gateway: gw,
        system_sync: sys,
        workspace: w,
        telemetry: tel,
        candidates: cand,
        top_skills_30d: &rep.skill_usage[..top_n],
        subagent_usage: &rep.subagent_usage,
        recommendations: &rep.recommendations,
    })?;

    let cold_sk_names: Vec<&str> = cand.cold_skills.iter().map(|s| s.name.as_str()).collect();
    let cold_sb_names: Vec<&str> = cand
        .cold_subagents
        .iter()
        .map(|s| s.preset.as_str())
        .collect();
    let cold_mc_names: Vec<&str> = cand
        .cold_mcp_servers
        .iter()
        .map(|s| s.server.as_str())
        .collect();
    #[derive(serde::Serialize)]
    #[serde(rename_all = "camelCase")]
    struct ContextAgentSummary<'a> {
        verdict: &'a str,
        generated_at: &'a str,
        rules_ok: bool,
        context_cache_ok: bool,
        constraints: [&'a ContextConstraint; 4],
        always_on_rules_kb: f64,
        dup_runtime: usize,
        skills_count: usize,
        frontmatter_chars: usize,
        subagent_presets: usize,
        cache_hit_pct30d: f64,
        stale_mcp_count: usize,
        cli_filter_all_saved_pct: f64,
        cli_filter_saved_pct30d: f64,
        watermark: Option<&'a str>,
        system_free_gib: Option<f64>,
        dev_free_gib: Option<f64>,
        safe_reclaim_gib: Option<f64>,
        cold_skills: Vec<&'a str>,
        cold_subagents: Vec<&'a str>,
        cold_mcp_servers: Vec<&'a str>,
        recommendations: &'a [String],
    }
    let agent_summary_json = serde_json::to_string(&ContextAgentSummary {
        verdict: &verdict,
        generated_at: &gen_at,
        rules_ok,
        context_cache_ok: con02_pass,
        constraints: [&con01, &con02, &con03, &con04],
        always_on_rules_kb: rules_kb,
        dup_runtime: dup_rt,
        skills_count: w.skills_count,
        frontmatter_chars: w.skills_frontmatter_chars,
        subagent_presets: w.subagent_presets_count,
        cache_hit_pct30d: hit_pct,
        stale_mcp_count,
        cli_filter_all_saved_pct: cli_flt_all_pct,
        cli_filter_saved_pct30d: cli_flt_30_pct,
        watermark: wm_str,
        system_free_gib: sys.system_free_gb,
        dev_free_gib: sys.dev_free_gb,
        safe_reclaim_gib: sys.safe_now_gb,
        cold_skills: cold_sk_names,
        cold_subagents: cold_sb_names,
        cold_mcp_servers: cold_mc_names,
        recommendations: &rep.recommendations,
    })?;

    Ok(BuiltContextAudit {
        verdict,
        report: rep,
        constraints: [con01, con02, con03, con04],
        compact_json,
        agent_summary_json,
    })
}
