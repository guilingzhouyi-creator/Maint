use super::analytics::get_maint_mem_cache_analytics;
use super::types::{BuiltMemCacheReport, McInsight};
use crate::charts::{ascii_bar, ascii_line_chart, AsciiLineChartOpts};
use maint_core::error::Result;
use maint_core::sync::write_atomic_utf8;
use serde_json::{json, Map, Value};
use std::path::Path;

fn fmt_opt(v: Option<f64>, suffix: &str) -> String {
    v.map_or_else(|| "-".to_owned(), |x| format!("{x}{suffix}"))
}

/// Write `reports\mem-cache-trend-latest.{json,md}` (`Build-MaintMemCacheReport`).
pub fn build_maint_mem_cache_report(
    out_dir: &Path,
    main_dir: &Path,
    hours: i64,
    live_sample: Option<&Value>,
) -> Result<BuiltMemCacheReport> {
    let analytics = get_maint_mem_cache_analytics(out_dir, main_dir, hours, 12, live_sample)?;
    let outp = maint_core::OutPaths::new(out_dir);
    let rep_dir = outp.reports_dir();
    if !rep_dir.exists() {
        std::fs::create_dir_all(&rep_dir)?;
    }
    let json_path = outp.memcache_trend_latest();
    let md_path = outp.memcache_trend_latest_md();
    write_atomic_utf8(&json_path, &serde_json::to_string(&analytics)?)?;

    let s = &analytics.summary;
    let sl = &analytics.slopes;
    let mut md = Vec::new();
    md.push(format!(
        "# 内存缓存命中率与运行时内存趋势分析报告 (v{} · UTC)",
        analytics.schema_version
    ));
    md.push(format!(
        "- 生成时间：{} ｜ 裁决：**{}** ｜ 观测窗口：**{}h**（窗内 **{}** 点 / 总台账 **{}** 点 ｜ 口径 `{}`）",
        analytics.generated_at, analytics.verdict, analytics.window_hours, s.window_samples, s.total_trend_samples, s.active_hit_basis
    ));
    md.push(format!("- 契约与口径：`{}`", analytics.contract));
    md.push(String::new());
    md.push("## 1. 核心缓存与内存运行态指标 (Executive KPIs)".to_owned());
    md.push(
        "| 维度 | 当前最新 | 窗内均值 | 极值 / 分位 | 趋势斜率 & 跑道预测 | 健康判定 |".to_owned(),
    );
    md.push("|---|---:|---:|---|---|---|".to_owned());

    let c_boot = s
        .latest_boot_copy_hit_pct
        .map_or_else(|| "-".to_owned(), |v| format!("开机累计 {v}%"));
    let s_boot = s
        .latest_boot_soft_hit_pct
        .map_or_else(|| "-".to_owned(), |v| format!("开机累计 {v}%"));
    let c_avg = s
        .avg_active_copy_hit_pct
        .map_or_else(|| "-".to_owned(), |v| format!("**{v}%**"));
    let c_ext = s.min_active_copy_hit_pct.map_or_else(
        || "无活跃CopyRead样本".to_owned(),
        |m| {
            format!(
                "P10={}% / Min={m}% (<70%共{}次)",
                s.p10_active_copy_hit_pct.unwrap_or(m),
                s.low_copy_hit_count
            )
        },
    );
    let s_avg = s
        .avg_soft_fault_hit_pct
        .map_or_else(|| "待积累".to_owned(), |v| format!("**{v}%**"));
    let s_ext = s.p10_soft_fault_hit_pct.map_or_else(
        || "新增物理页软命中统计".to_owned(),
        |p| format!("P10={p}% (样本={})", s.soft_samples),
    );
    let sb_run = if let Some(h) = sl.hours_to_standby_4gb {
        format!("预计 **{h}h** 触4GB线")
    } else if let Some(ss) = sl.standby_slope_2h_gb_h {
        format!("2h斜率 {ss} GB/h")
    } else {
        "平稳".to_owned()
    };
    let cm_run = if let Some(h) = sl.hours_to_commit_80 {
        format!("预计 **{h}h** 触80%线")
    } else if let Some(us) = sl.used_slope_2h_gb_h {
        format!(
            "Used {us}G/h · Com {}%/h",
            sl.commit_slope_2h_pct_h.unwrap_or(0.0)
        )
    } else {
        "平稳".to_owned()
    };
    let low_ops_note = if s.low_ops_filtered_samples > 0 {
        format!(", 已过滤低速{}点", s.low_ops_filtered_samples)
    } else {
        String::new()
    };
    let copy_health = if s.avg_active_copy_hit_pct.is_none_or(|v| v >= 70.0) {
        "NORMAL"
    } else {
        "LOW_HIT"
    };
    md.push(format!(
        "| **File-Cache CopyRead** | `{}` ({c_boot}) | {c_avg} (活跃{}点{low_ops_note}) | {c_ext} | 低命中<70%共 {} 次 | {copy_health} |",
        s.latest_regime, s.active_copy_samples, s.low_copy_hit_count
    ));
    md.push(format!(
        "| **SoftFault 页软命中** | {s_boot} | {s_avg} | {s_ext} | 硬缺页峰值 **{}/s** (>5K/s共{}次) | {} |",
        s.max_pages_in_sec,
        s.hard_fault_count,
        if s.recent_2h_cache_miss >= 2 { "THRASH_WARN" } else { "OK" }
    ));
    md.push(format!(
        "| **Standby 备用页池** | **{} GB** | {} GB | Min=**{} GB** · FreeZeroMin={}GB | {sb_run} | {} |",
        fmt_opt(s.latest_standby_gb, ""),
        fmt_opt(s.avg_standby_gb, ""),
        fmt_opt(s.min_standby_gb, ""),
        fmt_opt(s.min_free_zero_gb, ""),
        if s.standby_squeeze_count > 0 { "SQUEEZE" } else { "HEALTHY" }
    ));
    md.push(format!(
        "| **RAM 已用 / Commit** | **{} GB** ({}%) | {} GB ({}%) | Max=**{} GB** ({}%) · Comp均值={}MB | {cm_run} | {} |",
        fmt_opt(s.latest_used_gb, ""),
        fmt_opt(s.latest_commit_pct, ""),
        fmt_opt(s.avg_used_gb, ""),
        fmt_opt(s.avg_commit_pct, ""),
        fmt_opt(s.max_used_gb, ""),
        fmt_opt(s.max_commit_pct, ""),
        s.avg_comp_mb,
        if s.max_commit_pct.is_some_and(|c| c >= 80.0) { "HIGH_COMMIT" } else { "OK" }
    ));
    md.push(String::new());

    let hs = &analytics.hourly_series;
    if !hs.is_empty() {
        md.push("## 2. 缓存命中与内存压力趋势曲线 (Trend Curves)".to_owned());
        md.push("```text".to_owned());
        let hit_lbls: Vec<String> = hs
            .iter()
            .filter(|h| h.avg_copy_hit_pct.is_some())
            .map(|h| h.label.clone())
            .collect();
        let hit_vals: Vec<f64> = hs.iter().filter_map(|h| h.avg_copy_hit_pct).collect();
        if !hit_vals.is_empty() {
            md.extend(ascii_line_chart(&AsciiLineChartOpts {
                title:
                    "【曲线 A】近 24h 分时段文件缓存活跃命中率走势 (Hourly Active CopyReadHit %)",
                labels: &hit_lbls,
                values: &hit_vals,
                unit: "%",
                min_val: 0.0,
                threshold_val: Some(70.0),
                threshold_label: "WARN_70%",
                height: 7,
            }));
            md.push(String::new());
        }
        let sb_lbls: Vec<String> = hs
            .iter()
            .filter(|h| h.min_standby_gb.is_some())
            .map(|h| h.label.clone())
            .collect();
        let sb_vals: Vec<f64> = hs.iter().filter_map(|h| h.min_standby_gb).collect();
        if !sb_vals.is_empty() {
            md.extend(ascii_line_chart(&AsciiLineChartOpts {
                title: "【曲线 B】近 24h 分时段 Standby 最低备用页池走势 (Min Standby GB)",
                labels: &sb_lbls,
                values: &sb_vals,
                unit: "GB",
                min_val: 0.0,
                threshold_val: Some(4.0),
                threshold_label: "SQUEEZE_4G",
                height: 7,
            }));
            md.push(String::new());
        }
        let u_lbls: Vec<String> = hs.iter().map(|h| h.label.clone()).collect();
        let u_vals: Vec<f64> = hs.iter().map(|h| h.max_used_gb).collect();
        md.extend(ascii_line_chart(&AsciiLineChartOpts {
            title: "【曲线 C】近 24h 分时段物理内存峰值走势 (Peak Used RAM GB)",
            labels: &u_lbls,
            values: &u_vals,
            unit: "GB",
            min_val: 0.0,
            threshold_val: Some(25.6),
            threshold_label: "80%_LINE",
            height: 6,
        }));
        md.push(String::new());
        let max_h_pin = hs
            .iter()
            .map(|h| h.max_pages_in_sec)
            .fold(500.0_f64, f64::max);
        md.push("【柱图 D】近 24h 硬缺页峰值对比 (Hourly Peak PagesInput/s)".to_owned());
        for hr in hs {
            let bar = ascii_bar(hr.max_pages_in_sec, max_h_pin, 22);
            let c_txt = hr
                .avg_copy_hit_pct
                .map_or_else(|| "  n/a ".to_owned(), |v| format!("{v:5.1}%"));
            md.push(format!(
                "{} │ {bar} {:8.1}/s  (CopyHit:{c_txt} | SbMin:{:5.2}G | Top:{})",
                hr.hour,
                hr.max_pages_in_sec,
                hr.min_standby_gb.unwrap_or(0.0),
                hr.top_driver
            ));
        }
        md.push("```".to_owned());
        md.push(String::new());
    }

    md.push("## 3. 可追溯明细与归因表 (Traceable Attribution Tables)".to_owned());
    if !hs.is_empty() {
        md.push("### 3.1 近 24h 分时段缓存命中与压力聚合表".to_owned());
        md.push("| UTC 时段 | 样本(活跃) | CopyHit均值 / P10 | SoftHit均值 | PagesIn峰值 | Used均值 / 峰值 | Standby最低 | 突刺 | 主导态 | Head驱动家族 |".to_owned());
        md.push("|---|---:|---:|---:|---:|---:|---:|---:|---|---|".to_owned());
        for hr in hs.iter().rev().take(16) {
            let ch_txt = match hr.avg_copy_hit_pct {
                Some(a) => format!("{a}% / {}%", hr.p10_copy_hit_pct.unwrap_or(a)),
                None => "-".to_owned(),
            };
            md.push(format!(
                "| {} | {}({}) | {ch_txt} | {} | {}/s | {}/{}G | {} | {} | `{}` | {} |",
                hr.hour,
                hr.samples,
                hr.active_copy_cnt,
                fmt_opt(hr.avg_soft_hit_pct, "%"),
                hr.max_pages_in_sec,
                hr.avg_used_gb,
                hr.max_used_gb,
                fmt_opt(hr.min_standby_gb, "G"),
                hr.spike_cnt,
                hr.dominant_regime,
                hr.top_driver
            ));
        }
        md.push(String::new());
    }
    if !analytics.daily_series.is_empty() {
        md.push("### 3.2 按日内存与缓存基线汇总表".to_owned());
        md.push("| 日期 (UTC) | 样本(趋势/巡检) | CopyHit均值 | 低命中(<70%) | 硬缺页(>5K/s) | Used均值 / 峰值 | Commit均值 | Standby最低 | 开机CoreBoot |".to_owned());
        md.push("|---|---:|---:|---:|---:|---:|---:|---:|---:|".to_owned());
        for dr in analytics.daily_series.iter().rev() {
            md.push(format!(
                "| {} | {}({}/{}) | {} | {} | {} | {} / **{}G** | {}% | {} | {} |",
                dr.day,
                dr.samples,
                dr.trend_samples,
                dr.samples - dr.trend_samples,
                fmt_opt(dr.avg_copy_hit_pct, "%"),
                dr.low_hit_cnt,
                dr.hard_fault_cnt,
                dr.avg_used_gb,
                dr.max_used_gb,
                dr.avg_commit_pct,
                fmt_opt(dr.min_standby_gb, "G"),
                fmt_opt(dr.core_boot_gb, "G")
            ));
        }
        md.push(String::new());
    }
    if !analytics.top_drivers.is_empty() {
        md.push("### 3.3 内存与 Standby 挤压高频驱动家族 Top 10".to_owned());
        md.push("| 进程家族 | 趋势出现次数 | 占比 | 突刺次数 | 低命中叠加 | 均值 Private | 峰值 Private |".to_owned());
        md.push("|---|---:|---:|---:|---:|---:|---:|".to_owned());
        for td in &analytics.top_drivers {
            md.push(format!(
                "| **{}** | {} | {}% | {} | {} | {} MB | **{} MB** |",
                td.family,
                td.trend_hits,
                td.presence_pct,
                td.spike_hits,
                td.low_hit_hits,
                td.avg_priv_mb,
                td.max_priv_mb
            ));
        }
        md.push(String::new());
    }
    if !analytics.recent_spikes.is_empty() {
        md.push("### 3.4 最近突刺与低命中事件溯源 (Top 12)".to_owned());
        md.push("| UTC 时间 | 来源 | 触发 | Used / Commit% | Standby | PagesIn/s | CopyHit / SoftHit | 现场 Top 进程 |".to_owned());
        md.push("|---|---|---|---:|---:|---:|---:|---|".to_owned());
        for sp in &analytics.recent_spikes {
            let p_txt = if sp.top_io.is_empty() {
                sp.top_procs.clone()
            } else {
                format!("{} [IO:{}]", sp.top_procs, sp.top_io)
            };
            md.push(format!(
                "| {} | `{}` | `{}` | {}G / {}% | {}G | {} | {} / {} | {p_txt} |",
                sp.ts,
                sp.source,
                sp.triggers.join(","),
                sp.used_gb,
                sp.commit_pct,
                fmt_opt(sp.standby_gb, ""),
                fmt_opt(sp.pages_in_sec, ""),
                fmt_opt(sp.copy_hit_pct, "%"),
                fmt_opt(sp.soft_hit_pct, "%")
            ));
        }
        md.push(String::new());
    }

    md.push("## 4. 自动诊断结论与 Agent 机读契约 (Insights & Machine Contract)".to_owned());
    for ins in &analytics.insights {
        let c_part = if ins.cmd.is_empty() {
            String::new()
        } else {
            format!(" ｜ 命令：`{}`", ins.cmd)
        };
        md.push(format!(
            "- **[{} | {}]** {}{c_part}",
            ins.sev, ins.code, ins.msg
        ));
    }
    md.push(format!(
        "- **机读契约与产物**：紧凑 CLI 入口 `{} report memcache --agent-summary` ｜ JSON `{}` ｜ 原始流 `{}\\runtime-trend.jsonl`",
        maint_core::discovery::maint_exe_display(),
        json_path.display(),
        rep_dir.display()
    ));
    write_atomic_utf8(&md_path, &format!("{}\n", md.join("\n")))?;

    Ok(BuiltMemCacheReport {
        analytics,
        json_path,
        md_path,
    })
}

/// Bounded JSON summary matching `Invoke-MemCacheReport.ps1 -AgentSummary` (<= 3800 chars).
#[must_use]
pub fn format_mem_cache_agent_summary(built: &BuiltMemCacheReport, out_dir: &Path) -> String {
    let an = &built.analytics;
    let map_h = |take_n: usize| -> Vec<Value> {
        let skip = an.hourly_series.len().saturating_sub(take_n);
        an.hourly_series[skip..]
            .iter()
            .map(|h| {
                json!({
                    "hr": h.label, "n": h.samples, "cHit": h.avg_copy_hit_pct,
                    "cP10": h.p10_copy_hit_pct, "sHit": h.avg_soft_hit_pct,
                    "uMaxG": h.max_used_gb, "sbMinG": h.min_standby_gb,
                    "pinMax": h.max_pages_in_sec, "sp": h.spike_cnt,
                    "reg": h.dominant_regime, "drv": h.top_driver,
                })
            })
            .collect()
    };
    let map_d = |take_n: usize| -> Vec<Value> {
        let skip = an.daily_series.len().saturating_sub(take_n);
        an.daily_series[skip..]
            .iter()
            .map(|d| {
                json!({
                    "day": d.day, "n": d.samples, "cHit": d.avg_copy_hit_pct,
                    "sHit": d.avg_soft_hit_pct, "lowCnt": d.low_hit_cnt,
                    "hfCnt": d.hard_fault_cnt, "uMaxG": d.max_used_gb,
                    "sbMinG": d.min_standby_gb, "bootG": d.core_boot_gb,
                })
            })
            .collect()
    };
    let map_drv = |take_n: usize| -> Vec<Value> {
        an.top_drivers
            .iter()
            .take(take_n)
            .map(|d| {
                json!({
                    "fam": d.family, "hit": d.trend_hits, "sp": d.spike_hits,
                    "low": d.low_hit_hits, "avgM": d.avg_priv_mb, "maxM": d.max_priv_mb,
                })
            })
            .collect()
    };
    let map_sp = |take_n: usize| -> Vec<Value> {
        an.recent_spikes
            .iter()
            .take(take_n)
            .map(|sp| {
                let top_s = if sp.top_procs.chars().count() > 75 {
                    let mut t: String = sp.top_procs.chars().take(72).collect();
                    t.push_str("...");
                    t
                } else {
                    sp.top_procs.clone()
                };
                let mut m = Map::new();
                m.insert("ts".to_owned(), json!(sp.ts));
                m.insert("trig".to_owned(), json!(sp.triggers.join(",")));
                m.insert("uG".to_owned(), json!(sp.used_gb));
                m.insert("comP".to_owned(), json!(sp.commit_pct));
                m.insert("sbG".to_owned(), json!(sp.standby_gb));
                m.insert("pin".to_owned(), json!(sp.pages_in_sec));
                m.insert("cHit".to_owned(), json!(sp.copy_hit_pct));
                m.insert("sHit".to_owned(), json!(sp.soft_hit_pct));
                m.insert("top".to_owned(), json!(top_s));
                if !sp.top_io.is_empty() {
                    m.insert("io".to_owned(), json!(sp.top_io));
                }
                Value::Object(m)
            })
            .collect()
    };
    let trend_p = maint_core::OutPaths::new(out_dir).runtime_trend();
    let build = |h_n: usize, d_n: usize, drv_n: usize, sp_n: usize, ins_n: usize| -> String {
        let ins_v: Vec<&McInsight> = an.insights.iter().take(ins_n).collect();
        serde_json::to_string(&json!({
            "v": an.schema_version,
            "ts": an.generated_at,
            "contract": an.contract,
            "hours": an.window_hours,
            "verdict": an.verdict,
            "healthy": an.healthy,
            "summary": an.summary,
            "slopes": an.slopes,
            "hourly": map_h(h_n),
            "daily": map_d(d_n),
            "topDrivers": map_drv(drv_n),
            "spikes": map_sp(sp_n),
            "insights": ins_v,
            "reports": {
                "json": built.json_path.display().to_string(),
                "md": built.md_path.display().to_string(),
                "trend": trend_p.display().to_string(),
            }
        }))
        .unwrap_or_default()
    };
    let mut s = build(8, 5, 4, 3, 5);
    if s.chars().count() > 3800 {
        s = build(6, 4, 4, 2, 5);
        if s.chars().count() > 3800 {
            s = build(4, 4, 3, 2, 3);
        }
    }
    s
}
