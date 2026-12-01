use super::orchestrator::{build_context_analytics, ContextConstraint};
use crate::charts::{parse_utc_flex, round_n, val_bool, val_f64, val_i64, val_str};
use chrono::{DateTime, Utc};
use maint_core::config::Policy;
use maint_core::error::Result;
use maint_core::logging::{LogLevel, MaintEvent};
use maint_core::sync::write_atomic_utf8;
use maint_win32::os_env::write_maint_event;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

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
    let rtk_trusted = val_bool(rtk, "filtersTrusted").unwrap_or(false);
    let rtk_all_pct = val_f64(rtk, "allTimeSavedPct").unwrap_or(0.0);
    let rtk_30_pct = val_f64(rtk, "savedPct30d").unwrap_or(0.0);
    let rtk_7_pct = val_f64(rtk, "savedPct7d");
    let con03_pass = drift.is_object()
        && !drifted
        && rtk.is_object()
        && rtk_cfg_ok
        && rtk_flt > 0
        && rtk_trusted
        && stale_mcp_count == 0;
    let con03 = ContextConstraint {
        id: "CON-CTX-03".to_owned(),
        pass: con03_pass,
        sev: if con03_pass { "S0_INFO" } else { "S2_MEDIUM" }.to_owned(),
        tier: "T0_READONLY".to_owned(),
        detail: format!(
            "drifted={drifted} (agyB={},dmB={}), staleMcp={stale_mcp_count}, rtkCfg={rtk_cfg_ok}, rtkFlt={rtk_flt} (trusted={rtk_trusted}), rtkAllSaved={rtk_all_pct}% (30d={rtk_30_pct}%,7d={}%)",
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
        let af_ver = val_str(drift, "version").unwrap_or_else(|| "unknown".to_owned());
        let af_upd = val_str(drift, "autoUpdate").unwrap_or_else(|| "unknown".to_owned());
        let af_spills = val_i64(drift, "spillsCount").unwrap_or(0);
        let af_spill_mb = round_n(
            val_i64(drift, "spillsBytes").unwrap_or(0) as f64 / 1_048_576.0,
            2,
        );
        let af_calls = val_i64(tel, "agyFastCalls30d").unwrap_or(0);
        let af_ops = val_i64(tel, "agyFastLogicalOps30d").unwrap_or(0);
        let af_cli = val_i64(tel, "agyFastCliCalls30d").unwrap_or(0);
        let af_pack = val_f64(tel, "agyFastAvgPack30d").unwrap_or(0.0);
        md.push(format!(
            "- **插件与 RTK/Magpie 联动 (`CON-CTX-03`: {})**：`agy-fast` v{af_ver} ({}B, autoUpdate={af_upd}, 30d={af_calls}次/{af_ops}ops={af_pack}x, cli={af_cli}, spills={af_spills}/{af_spill_mb}MB) / `dev-memory`={}B ｜ 废弃 MCP={stale_mcp_count} ｜ `rtk` 全量省 **{}** tok (**{rtk_all_pct}%**, oversized={}), 30d=**{rtk_30_pct}%**, 7d=**{}%**, trusted={rtk_trusted}, recall={}%{bili_txt}",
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
        "rulesOk": rules_ok,
        "contextCacheOk": con02_pass,
        "constraints": [con01, con02, con03, con04],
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
