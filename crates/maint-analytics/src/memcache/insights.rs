use super::types::{McDriver, McInsight, McNextAction, McSpikeRecord, McThresholds, TrendPt};
use crate::shared::val_bool;
use chrono::{DateTime, Utc};
use maint_core::math::round_n;
use serde_json::Value;

pub(super) struct InsightsInput<'a> {
    pub now_utc: DateTime<Utc>,
    pub all_trend: &'a [TrendPt],
    pub elev_snap: Option<&'a Value>,
    pub cache_miss_win: &'a [&'a McSpikeRecord],
    pub latest_pt: Option<&'a TrendPt>,
    pub max_rep_sec: Option<f64>,
    pub sb_squeeze_cnt: usize,
    pub max_pages_in: f64,
    pub avg_active_copy_hit: Option<f64>,
    pub p10_copy_hit: Option<f64>,
    pub low_copy_hit_cnt: usize,
    pub avg_soft_hit: Option<f64>,
    pub min_standby_gb: Option<f64>,
    pub top_drivers: &'a [McDriver],
    pub hours_to_standby_4: Option<f64>,
    pub eff_sb_slope: Option<f64>,
    pub hours_to_commit_80: Option<f64>,
    pub used_slope_2h: Option<f64>,
    pub eff_commit_slope: Option<f64>,
    pub is_tail_recovering: bool,
    pub cfg: &'a McThresholds,
}

pub(super) struct InsightsOutput {
    pub insights: Vec<McInsight>,
    pub verdict: String,
    pub healthy: bool,
    pub next_actions: Vec<McNextAction>,
    pub max_pages_in_2h: Option<f64>,
    pub min_standby_2h: Option<f64>,
    pub recent_2h_cache_miss: usize,
    pub thrash_in_2h: usize,
}

pub(super) fn build_insights_and_verdict(inp: &InsightsInput<'_>) -> InsightsOutput {
    let InsightsInput {
        now_utc,
        all_trend,
        elev_snap,
        cache_miss_win,
        latest_pt,
        max_rep_sec,
        sb_squeeze_cnt,
        max_pages_in,
        avg_active_copy_hit,
        p10_copy_hit,
        low_copy_hit_cnt,
        avg_soft_hit,
        min_standby_gb,
        top_drivers,
        hours_to_standby_4,
        eff_sb_slope,
        hours_to_commit_80,
        used_slope_2h,
        eff_commit_slope,
        is_tail_recovering,
        cfg,
    } = *inp;
    // Insights & verdict (zero-alloc single-pass over trailing 2h slice)
    let mut max_pages_2h_raw: Option<f64> = None;
    let mut min_sb_non_cold: Option<f64> = None;
    let mut min_sb_any: Option<f64> = None;
    let mut thrash_in_2h = 0usize;
    for p in all_trend {
        if (now_utc - p.dt).num_seconds() > 7200 {
            continue;
        }
        max_pages_2h_raw = Some(max_pages_2h_raw.map_or(p.pages_in_sec, |m| m.max(p.pages_in_sec)));
        if let Some(sb) = p.standby_gb {
            min_sb_any = Some(min_sb_any.map_or(sb, |m| m.min(sb)));
            if !p.is_cold_empty {
                min_sb_non_cold = Some(min_sb_non_cold.map_or(sb, |m| m.min(sb)));
            }
        }
        if matches!(
            p.regime.as_ref(),
            "HARD_FAULT_BURST" | "STANDBY_SQUEEZE" | "REPURPOSE_THRASH"
        ) {
            thrash_in_2h += 1;
        }
    }
    let max_pages_in_2h = max_pages_2h_raw.map(|v| round_n(v, 1));
    let min_standby_2h = min_sb_non_cold.or(min_sb_any).map(|v| round_n(v, 2));
    let recent_2h_cache_miss = cache_miss_win
        .iter()
        .filter(|s| (now_utc - s.dt).num_seconds() <= 7200)
        .count();

    let mut insights: Vec<McInsight> = Vec::new();
    let mem_comp_enabled = elev_snap
        .as_ref()
        .and_then(|e| e.get("mmAgent"))
        .and_then(|m| val_bool(m, "memoryCompression"))
        .unwrap_or(true);
    if !mem_comp_enabled {
        insights.push(McInsight {
            code: "MC-COMPRESSION-OFF".to_owned(),
            sev: "S2_MEDIUM".to_owned(),
            msg: "Windows 内存压缩 (MMAgent MemoryCompression) 当前关闭，高负载时易放大硬换页"
                .to_owned(),
            cmd: format!(
                "{} uac-batch --plan <tune-memory-plan.json>",
                maint_core::discovery::maint_exe_display()
            ),
        });
    }
    let pin2h_disp = max_pages_in_2h.map_or_else(|| "n/a".to_owned(), |v| format!("{v}/s"));
    let sb2h_disp = min_standby_2h.map_or_else(|| "n/a".to_owned(), |v| format!("{v}GB"));
    if recent_2h_cache_miss >= 2 || thrash_in_2h >= 2 {
        insights.push(McInsight {
            code: "MC-CACHE-THRASH".to_owned(),
            sev: "S2_MEDIUM".to_owned(),
            msg: format!("近2h检测到多次硬缺页/缓存抖动 (2h CACHE_MISS={recent_2h_cache_miss}次, Thrash窗口={thrash_in_2h}次, 2h峰值PagesIn={pin2h_disp}, 2h Standby最低={sb2h_disp}; 24h峰值={max_pages_in}/s)"),
            cmd: format!("{} governor --once", maint_core::discovery::maint_exe_display()),
        });
    } else if max_rep_sec.is_some_and(|r| r >= cfg.rep_thrash_lim) && sb_squeeze_cnt > 0 {
        insights.push(McInsight {
            code: "MC-HIST-THRASH".to_owned(),
            sev: "S1_LOW".to_owned(),
            msg: format!("近24h曾出现备用页驱逐抖动 (最大Repurposed={}/s, Standby挤压={sb_squeeze_cnt}次, 24h峰值PagesIn={max_pages_in}/s; 近2h已回稳 2h峰值={pin2h_disp})", max_rep_sec.unwrap_or(0.0)),
            cmd: String::new(),
        });
    }
    if let Some(avg_c) = avg_active_copy_hit {
        if avg_c < cfg.copy_warn_pct || p10_copy_hit.is_some_and(|p| p < 45.0) {
            let top_d = top_drivers
                .first()
                .map(|d| d.family.as_str())
                .unwrap_or("unknown");
            insights.push(McInsight {
                code: "MC-LOW-COPYHIT".to_owned(),
                sev: "S2_MEDIUM".to_owned(),
                msg: format!("活跃文件缓存命中偏低 (均值={avg_c}%, P10={}%, <{}% 共{low_copy_hit_cnt}点; 主关联进程={top_d})", p10_copy_hit.unwrap_or(0.0), cfg.copy_warn_pct),
                cmd: format!("{} report memcache --agent-summary", maint_core::discovery::maint_exe_display()),
            });
        }
    }
    if let Some(avg_s) = avg_soft_hit {
        if avg_s < cfg.soft_warn_pct {
            insights.push(McInsight {
                code: "MC-LOW-SOFTHIT".to_owned(),
                sev: "S2_MEDIUM".to_owned(),
                msg: format!(
                    "Standby/Modified 物理页软命中率偏低 (均值={avg_s}% < {}%), 硬读盘比例升高",
                    cfg.soft_warn_pct
                ),
                cmd: format!(
                    "{} audit --scope Quick --no-wsl --agent-summary",
                    maint_core::discovery::maint_exe_display()
                ),
            });
        }
    }
    let latest_sb_val = latest_pt.and_then(|p| p.standby_gb);
    let latest_com_val = latest_pt.map_or(0.0, |p| p.commit_pct);
    let latest_sb_disp = latest_sb_val.map_or_else(|| "n/a".to_owned(), |v| format!("{v}GB"));
    let sb_under_stress =
        latest_sb_val.is_some_and(|v| v < 8.0) || min_standby_2h.is_some_and(|v| v < 6.0);
    if sb_squeeze_cnt > 0 || (hours_to_standby_4.is_some_and(|h| h <= 4.0) && sb_under_stress) {
        let runway_str = hours_to_standby_4.map_or_else(String::new, |h| {
            format!(
                ", 按斜率 {}GB/h 预计 {h}h 跌破 {}GB",
                eff_sb_slope.unwrap_or(0.0),
                cfg.sb_warn_gb
            )
        });
        insights.push(McInsight {
            code: "MC-STANDBY-SQUEEZE".to_owned(),
            sev: "S2_MEDIUM".to_owned(),
            msg: format!("Standby 缓存余量受压 (当前={latest_sb_disp}, 2h最低={sb2h_disp}, 挤压次数={sb_squeeze_cnt}{runway_str})"),
            cmd: format!("{} governor --once", maint_core::discovery::maint_exe_display()),
        });
    } else if hours_to_standby_4.is_some_and(|h| h <= 4.0) {
        insights.push(McInsight {
            code: "MC-STANDBY-TREND".to_owned(),
            sev: "S1_LOW".to_owned(),
            msg: format!("Standby 缓存正常流转下降但余量充足 (当前={latest_sb_disp}, 2h最低={sb2h_disp}, 斜率={}GB/h)", eff_sb_slope.unwrap_or(0.0)),
            cmd: String::new(),
        });
    }

    let high_commit_climb = (hours_to_commit_80.is_some_and(|h| h <= 3.5)
        && latest_com_val >= 65.0
        && !is_tail_recovering)
        || (used_slope_2h.is_some_and(|s| s >= cfg.creep_slope_lim)
            && latest_com_val >= 70.0
            && !is_tail_recovering);
    if high_commit_climb {
        let h_msg = hours_to_commit_80.map_or_else(
            || format!("当前Commit={latest_com_val}% 呈持续攀升"),
            |h| format!("预计 {h}h 触及 {}% Commit", cfg.commit_warn_pct),
        );
        insights.push(McInsight {
            code: "MC-MEM-CREEP-RUNWAY".to_owned(),
            sev: "S2_MEDIUM".to_owned(),
            msg: format!(
                "内存占用持续爬坡 (2h斜率={}GB/h, Commit斜率={}%/h; {h_msg})",
                used_slope_2h.unwrap_or(0.0),
                eff_commit_slope.unwrap_or(0.0)
            ),
            cmd: format!(
                "{} audit --scope Quick --no-wsl --agent-summary",
                maint_core::discovery::maint_exe_display()
            ),
        });
    } else if used_slope_2h.is_some_and(|s| s >= cfg.creep_slope_lim * 2.0)
        && !is_tail_recovering
        && latest_com_val < 70.0
    {
        insights.push(McInsight {
            code: "MC-WORKLOAD-RAMP".to_owned(),
            sev: "S1_LOW".to_owned(),
            msg: format!(
                "近2h处于正常负载抬升 (2h斜率={}GB/h, 当前Commit={latest_com_val}%, Standby={latest_sb_disp})",
                used_slope_2h.unwrap_or(0.0)
            ),
            cmd: String::new(),
        });
    }
    if let Some(td0) = top_drivers.first() {
        if td0.spike_hits >= 2 {
            insights.push(McInsight {
                code: "MC-DRIVER-PRESSURE".to_owned(),
                sev: "S1_LOW".to_owned(),
                msg: format!(
                    "内存突刺头号驱动家族: {} (突刺命中={}次, 峰值={}MB, 常驻出现率={}%)",
                    td0.family, td0.spike_hits, td0.max_priv_mb, td0.presence_pct
                ),
                cmd: String::new(),
            });
        }
    }
    if insights.is_empty() {
        let ch_disp = avg_active_copy_hit.map_or_else(|| "n/a".to_owned(), |v| format!("{v}%"));
        let sb_disp = min_standby_gb.map_or_else(|| "n/a".to_owned(), |v| format!("{v}GB"));
        insights.push(McInsight {
            code: "MC-OK".to_owned(),
            sev: "S0_INFO".to_owned(),
            msg: format!("观测期内缓存命中与 Standby 页池整体健康 (活跃CopyHit均值={ch_disp}, Standby最低={sb_disp})"),
            cmd: String::new(),
        });
    }

    let med_cnt = insights.iter().filter(|i| i.sev == "S2_MEDIUM").count();
    let verdict = if recent_2h_cache_miss >= 3
        || (thrash_in_2h >= 3 && min_standby_gb.is_some_and(|m| m < 2.5))
    {
        "CRITICAL_THRASH"
    } else if med_cnt >= 2 {
        "DEGRADED"
    } else if med_cnt >= 1 {
        "ADVISORY"
    } else {
        "HEALTHY"
    }
    .to_owned();
    let healthy = matches!(verdict.as_str(), "HEALTHY" | "ADVISORY")
        && recent_2h_cache_miss < 2
        && thrash_in_2h < 2;

    let mut next_actions: Vec<McNextAction> = Vec::new();
    for ins in &insights {
        if !ins.cmd.is_empty() && !next_actions.iter().any(|n| n.cmd == ins.cmd) {
            next_actions.push(McNextAction {
                code: ins.code.clone(),
                sev: ins.sev.clone(),
                cmd: ins.cmd.clone(),
            });
        }
    }

    InsightsOutput {
        insights,
        verdict,
        healthy,
        next_actions,
        max_pages_in_2h,
        min_standby_2h,
        recent_2h_cache_miss,
        thrash_in_2h,
    }
}
