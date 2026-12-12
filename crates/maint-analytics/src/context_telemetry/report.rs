use super::orchestrator::{
    build_context_analytics_for_main_dir, ContextCandidates, ContextConstraint,
    ContextTelemetryReport, ContextTotals, SkillUsageRow, SubagentUsageRow, TelemetryMetrics,
    WorkspaceSummary,
};
use super::probes::{GlobalContextAudit, MagpieMcpAudit, SystemSyncAudit};
use super::rtk::RtkLeaksAudit;
use maint_core::config::Policy;
use maint_core::error::Result;
use maint_core::logging::{parse_utc_datetime as parse_utc_flex, LogLevel, MaintEvent};
use maint_core::math::round_n;
use maint_core::sync::write_atomic_utf8;
use maint_core::UtcTimestamp;
use maint_win32::os_env::write_maint_event;
use serde::{Deserialize, Serialize};
use serde_json::json;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ContextHistoryRow {
    ts: String,
    verdict: String,
    #[serde(rename = "rulesKb")]
    rules_kb: f64,
    #[serde(rename = "cacheHitPct30d")]
    cache_hit_pct_30d: f64,
    #[serde(rename = "rtkAllSavedPct")]
    rtk_all_saved_pct: f64,
    #[serde(rename = "rtkSavedPct30d")]
    rtk_saved_pct_30d: f64,
    #[serde(rename = "staleMcp")]
    stale_mcp: usize,
    #[serde(rename = "systemFreeGb")]
    system_free_gb: Option<f64>,
    #[serde(rename = "devFreeGb")]
    dev_free_gb: Option<f64>,
    #[serde(rename = "safeGcGb")]
    safe_gc_gb: Option<f64>,
}
use std::path::{Path, PathBuf};

pub struct BuiltContextAudit {
    pub verdict: String,
    pub latest_json_path: PathBuf,
    pub latest_md_path: PathBuf,
    pub agent_summary_json: String,
    pub md_text: String,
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
    rtk: &'a RtkLeaksAudit,
    magpie: &'a MagpieMcpAudit,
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

/// Run T0 read-only context audit and produce `reports\context-audit-latest.{json,md}` (`Invoke-ContextAudit.ps1`).
pub fn invoke_context_audit(
    home: &Path,
    out_dir: &Path,
    main_dir: &Path,
    policy: &Policy,
    force_refresh: bool,
    op_id: &str,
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
    let mut rep: ContextTelemetryReport = if need_run {
        build_context_analytics_for_main_dir(home, out_dir, Some(main_dir), policy)?
    } else {
        maint_core::read_json_no_bom(&ctx_json_path)?
    };

    let t = &rep.totals;
    let g = &rep.global;
    let w = &rep.workspace;
    let tel = &rep.telemetry;
    let cand = &rep.candidates;
    let rtk = &rep.rtk;
    let mag = &rep.magpie;
    let sys = &rep.system_sync;
    let stale_mcp_count = mag.stale_mcp_dirs.len();

    let rules_ok = rep.rules_healthy;
    let rules_kb = t.always_on_rules_kb;
    let glob_kb = g.global_rules_kb;
    let dup_rt = t.duplicate_runtime_plugins_count;
    let forb_cnt = g.forbidden_plugins_enabled.len();

    let con01 = ContextConstraint {
        id: "CON-CTX-01".to_owned(),
        pass: rules_ok,
        sev: if rules_ok { "S0_INFO" } else { "S2_MEDIUM" }.to_owned(),
        tier: "T0_READONLY".to_owned(),
        detail: format!("alwaysOnRules={rules_kb}KB (globalRules={glob_kb}KB), dupRuntime={dup_rt}, forbiddenPlugins={forb_cnt}"),
    };

    let con02_pass = cand.cold_skills.is_empty()
        && cand.cold_subagents.is_empty()
        && cand.cold_mcp_servers.is_empty();
    let steps_30d = tel.steps_30d;
    let hit_pct = tel.cache_hit_ratio_pct_30d;
    let con02 = ContextConstraint {
        id: "CON-CTX-02".to_owned(),
        pass: con02_pass,
        sev: if con02_pass { "S0_INFO" } else { "S1_LOW" }.to_owned(),
        tier: "T0_READONLY".to_owned(),
        detail: format!(
            "steps30d={steps_30d}, cacheHit={hit_pct}%, coldSkills={}, coldSubagents={}, coldMcp={}",
            cand.cold_skills.len(),
            cand.cold_subagents.len(),
            cand.cold_mcp_servers.len()
        ),
    };

    let drift = &g.plugin_drift;
    let monitored_installed = !drift.plugins.is_empty();
    let drifted = if monitored_installed {
        drift.drifted
    } else {
        false
    };
    let monitored_rule_bytes: u64 = drift.plugins.iter().map(|p| p.rule_bytes).sum();
    let rtk_enabled = policy.context_governance.rtk_audit_enabled;
    let rtk_cfg_ok = rtk.config_exists;
    let rtk_flt = rtk.active_filters;
    let rtk_trusted = rtk.filters_trusted;
    let rtk_all_pct = rtk.all_time_saved_pct;
    let rtk_30_pct = rtk.saved_pct_30d;
    let rtk_7_pct = rtk.saved_pct_7d;
    let rtk_ok = !rtk_enabled || (rtk_cfg_ok && rtk_flt > 0 && rtk_trusted);
    let con03_pass = !drifted && stale_mcp_count == 0 && rtk_ok;
    let con03 = ContextConstraint {
        id: "CON-CTX-03".to_owned(),
        pass: con03_pass,
        sev: if con03_pass { "S0_INFO" } else { "S2_MEDIUM" }.to_owned(),
        tier: "T0_READONLY".to_owned(),
        detail: if rtk_enabled {
            format!(
                "drifted={drifted} (monitoredB={monitored_rule_bytes}, plugins={}), staleMcp={stale_mcp_count}, rtkCfg={rtk_cfg_ok}, rtkFlt={rtk_flt} (trusted={rtk_trusted}), rtkAllSaved={rtk_all_pct}% (30d={rtk_30_pct}%,7d={})",
                drift.plugins.len(),
                rtk_7_pct.map_or_else(|| "null".to_owned(), |v| v.to_string())
            )
        } else {
            format!(
                "drifted={drifted} (monitoredB={monitored_rule_bytes}, plugins={}), staleMcp={stale_mcp_count}, rtkAudit=disabled",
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
        id: "CON-CTX-04".to_owned(),
        pass: sys_ok,
        sev: if sys_ok { "S0_INFO" } else { "S1_LOW" }.to_owned(),
        tier: "T0_READONLY".to_owned(),
        detail: if ag_present {
            format!(
                "wm={}, Sys={}GB, Dev={}GB, safeGC={}GB, audit={}, warnErr24h={warn_err_24h}",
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
    let compact = ContextAuditCompact {
        schema_version: super::probes::CONTEXT_SCHEMA_VERSION,
        generated_at: &gen_at,
        verdict: &verdict,
        constraints: [&con01, &con02, &con03, &con04],
        totals: t,
        global: g,
        rtk,
        magpie: mag,
        system_sync: sys,
        workspace: w,
        telemetry: tel,
        candidates: cand,
        top_skills_30d: &rep.skill_usage[..top_n],
        subagent_usage: &rep.subagent_usage,
        recommendations: &rep.recommendations,
    };

    let rep_dir = op.reports_dir();
    if !rep_dir.exists() {
        std::fs::create_dir_all(&rep_dir)?;
    }
    let latest_json_path = op.context_audit_latest_json();
    let latest_md_path = op.context_audit_latest_md();
    write_atomic_utf8(&latest_json_path, &serde_json::to_string(&compact)?)?;

    let ctx_hist_path = op.context_history();
    let hist_entry = ContextHistoryRow {
        ts: gen_at.clone(),
        verdict: verdict.clone(),
        rules_kb,
        cache_hit_pct_30d: hit_pct,
        rtk_all_saved_pct: rtk_all_pct,
        rtk_saved_pct_30d: rtk_30_pct,
        stale_mcp: stale_mcp_count,
        system_free_gb: sys.system_free_gb,
        dev_free_gb: sys.dev_free_gb,
        safe_gc_gb: sys.safe_now_gb,
    };
    let gen_dt = parse_utc_flex(&gen_at);
    let _ = maint_core::RollingStore::<ContextHistoryRow>::new(&ctx_hist_path, 90)
        .with_compaction_slack(18)
        .append_or_replace_last_capped(&hist_entry, |last| {
            last.verdict == verdict
                && gen_dt
                    .zip(parse_utc_flex(&last.ts))
                    .is_some_and(|(g_dt, l_dt)| (g_dt - l_dt).num_seconds() < 600)
        });

    let mut md = vec![
        "# 上下文占用、命中率与冷门淘汰巡检报告 (T0 只读 · UTC)".to_owned(),
        format!(
            "- 生成时间：{gen_at} ｜ 状态：**{verdict}** ｜ 新增解析转录：{} 份（全量 {} 份）",
            rep.parsed_fresh_transcripts,
            tel.sessions_total
        ),
        format!(
            "- **常驻规则基线 (`CON-CTX-01`: {})**：合计 **{} KB**（全局规则={} KB, 工作区 `AGENTS.md`={} KB）｜ 运行时重复插件={} ｜ 禁用插件启用数={}",
            con01.pass, rules_kb, glob_kb, w.agents_md_kb, dup_rt, forb_cnt
        ),
        format!(
            "- **工作区资产规模**：Skills=**{}**（索引 ~{} chars, 正文 {} KB）｜ SubAgents=**{}**（{} KB）｜ 活跃插件 MCP={}",
            w.skills_count,
            w.skills_frontmatter_chars,
            round_n(w.skills_md_bytes as f64 / 1024.0, 1),
            w.subagent_presets_count,
            round_n(w.subagent_md_bytes as f64 / 1024.0, 1),
            w.mcp_servers.len()
        ),
        format!(
            "- **30 天推理缓存与命中 (`CON-CTX-02`)**：推理步={} ｜ 均 `input={}` ｜ 均 `cache_read={}`（命中率 **{}%**）",
            steps_30d,
            tel.avg_input_tokens_30d,
            tel.avg_cache_read_tokens_30d,
            hit_pct
        ),
    ];
    {
        let gw_folds = mag.bili_saved.folds.unwrap_or(0);
        let gw_txt = if gw_folds > 0 {
            format!(" ｜ Gateway folds={gw_folds}")
        } else {
            String::new()
        };
        let bt_calls = tel.batch_tool_calls_30d;
        let bt_ops = tel.batch_tool_logical_ops_30d;
        let bt_cli = tel.batch_tool_cli_calls_30d;
        let bt_pack = tel.batch_tool_avg_pack_30d;
        let primary_pl = drift.plugins.first();
        let p_ver = primary_pl
            .and_then(|p| p.version.as_deref())
            .unwrap_or("none");
        let p_upd = primary_pl
            .and_then(|p| p.auto_update.as_deref())
            .unwrap_or("unknown");
        let p_spills: usize = drift.plugins.iter().map(|p| p.spills_count).sum();
        let p_spill_bytes: u64 = drift.plugins.iter().map(|p| p.spills_bytes).sum();
        let p_spill_mb = round_n(p_spill_bytes as f64 / 1_048_576.0, 2);
        md.push(format!(
            "- **插件与 RTK/网关联动 (`CON-CTX-03`: {})**：监控插件={} (primary v{p_ver}, autoUpdate={p_upd}, totalRules={monitored_rule_bytes}B, 30d={bt_calls}次/{bt_ops}ops={bt_pack}x, cli={bt_cli}, spills={p_spills}/{p_spill_mb}MB) ｜ 废弃 MCP={stale_mcp_count} ｜ `rtk` 全量省 **{}** tok (**{rtk_all_pct}%**, oversized={}), 30d=**{rtk_30_pct}%**, 7d=**{}%**, trusted={rtk_trusted}, recall={}%{gw_txt}",
            con03.pass,
            drift.plugins.len(),
            rtk.all_time_saved_tokens,
            rtk.oversized_excluded,
            rtk_7_pct.map_or_else(|| "n/a".to_owned(), |v| v.to_string()),
            rtk.recall_rate_pct
        ));
    }
    if ag_present || sys.audit_present {
        let safe_ids = sys.safe_now_ids.join(",");
        md.push(format!(
            "- **系统与磁盘 GC 协同 (`CON-CTX-04`: {})**：水位=**{}** (Sys可用={}GB, Dev可用={}GB) ｜ 可直清GC=**{} GB** [{safe_ids}] ｜ 系统巡检={} ({}), 24h WARN/ERR={warn_err_24h}",
            con04.pass,
            wm_str.unwrap_or("UNKNOWN"),
            sys.system_free_gb.unwrap_or(0.0),
            sys.dev_free_gb.unwrap_or(0.0),
            sys.safe_now_gb.unwrap_or(0.0),
            sys.audit_verdict.as_deref().unwrap_or("UNKNOWN"),
            sys.audit_scope.as_deref().unwrap_or("")
        ));
    }
    if !rep.recommendations.is_empty() {
        md.push(String::new());
        md.push("## 自动识别的优化与淘汰候选".to_owned());
        for r in &rep.recommendations {
            md.push(format!("- {r}"));
        }
    }
    md.push(String::new());
    md.push("## 工作区技能近 30 天真实读取排行 (Top 8 & Bottom 5)".to_owned());
    for sk in rep.skill_usage.iter().take(8) {
        md.push(format!(
            "- `{}`: 30d={}, all={}, sessions={}, size={}B",
            sk.name, sk.reads30d, sk.reads_all, sk.sessions, sk.md_bytes
        ));
    }
    if !rep.skill_usage.is_empty() {
        rep.skill_usage.sort_by(|a, b| {
            a.reads30d
                .cmp(&b.reads30d)
                .then_with(|| a.reads_all.cmp(&b.reads_all))
                .then_with(|| a.name.cmp(&b.name))
        });
        let b_txt: Vec<String> = rep
            .skill_usage
            .iter()
            .take(5)
            .map(|s| format!("`{}`({})", s.name, s.reads30d))
            .collect();
        md.push(format!("- **最低频 5 项**: {}", b_txt.join(", ")));
    }
    md.push(String::new());
    md.push("## SubAgent 预置真实分派统计".to_owned());
    for sb in &rep.subagent_usage {
        md.push(format!(
            "- `{}`: 30d={}, all={}, sessions={}",
            sb.preset, sb.calls30d, sb.calls_all, sb.sessions
        ));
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
        "rtkAllSavedPct": rtk_all_pct, "rtkAllSavedTok": rtk.all_time_saved_tokens,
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
    let agent_summary_json = serde_json::to_string(&json!({
        "verdict": verdict,
        "generatedAt": gen_at,
        "rulesOk": rules_ok,
        "contextCacheOk": con02_pass,
        "constraints": [con01, con02, con03, con04],
        "alwaysOnRulesKb": rules_kb,
        "dupRuntime": dup_rt,
        "skillsCount": w.skills_count,
        "frontmatterChars": w.skills_frontmatter_chars,
        "subagentPresets": w.subagent_presets_count,
        "cacheHitPct30d": hit_pct,
        "staleMcpCount": stale_mcp_count,
        "rtkAllSavedPct": rtk_all_pct,
        "rtkSavedPct30d": rtk_30_pct,
        "watermark": wm_str,
        "systemFreeGb": sys.system_free_gb,
        "devFreeGb": sys.dev_free_gb,
        "safeGcGb": sys.safe_now_gb,
        "coldSkills": cold_sk_names,
        "coldSubagents": cold_sb_names,
        "coldMcpServers": cold_mc_names,
        "recommendations": rep.recommendations,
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
