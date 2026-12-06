use super::analytics::get_maint_gc_analytics;
use super::ledger_io::gc_ledger_path;
use super::types::BuiltGcTrendReport;
use crate::charts::{ascii_bar, ascii_line_chart, AsciiLineChartOpts};
use maint_core::error::Result;
use maint_core::sync::write_atomic_utf8;
use serde_json::{json, Value};
use std::path::Path;

/// Write `reports\gc-trend-latest.{json,md}` (`Build-MaintGcTrendReport`).
pub fn build_maint_gc_trend_report(
    out_dir: &Path,
    main_dir: &Path,
    sync_history: bool,
) -> Result<BuiltGcTrendReport> {
    let analytics = get_maint_gc_analytics(out_dir, main_dir, sync_history, 20)?;
    let pol = maint_core::global_policy_pool()
        .snapshot_for(main_dir)
        .map(|s| s.policy)
        .unwrap_or_default();
    let dev_yellow_gb = pol.autogc.resolved_watermark_yellow_gb();
    let dev_yellow_label = format!("YELLOW_{dev_yellow_gb:.0}G");
    let m1_healthy_gb = pol.thresholds.resolved_m1_healthy_gb();
    let m1_healthy_label = format!("HEALTHY_{m1_healthy_gb:.0}G");
    let outp = maint_core::OutPaths::new(out_dir);
    let rep_dir = outp.reports_dir();
    if !rep_dir.exists() {
        std::fs::create_dir_all(&rep_dir)?;
    }
    let json_path = outp.gc_trend_latest_json();
    let md_path = outp.gc_trend_latest_md();
    let ledger_path = gc_ledger_path(out_dir);
    write_atomic_utf8(&json_path, &serde_json::to_string(&analytics)?)?;

    let s = &analytics.summary;
    let mut md = Vec::new();
    md.push(format!(
        "# 自动化 GC 累计回收与磁盘趋势分析报告 (v{} · UTC)",
        analytics.schema_version
    ));
    let first_d = s.first_day.as_deref().unwrap_or("-");
    let last_d = s.last_day.as_deref().unwrap_or("-");
    md.push(format!(
        "- 生成时间：{} ｜ 观测区间：**{first_d} .. {last_d}**（共 **{}** 天 · 有效台账 **{}** 笔：磁盘 `{}` 次 / 运行时内存 `{}` 次）",
        analytics.generated_at, s.days_observed, s.total_events, s.disk_runs, s.mem_runs
    ));
    md.push(format!("- 契约与口径：`{}`", analytics.contract));
    md.push(String::new());

    md.push("## 1. 核心累计指标总览 (Executive KPIs)".to_owned());
    md.push("| 维度 | 累计总回收 | 系统盘 | Dev Drive | 其他 / LZX无损 | 近 24h | 近 7d | 当前实时水位 / 预测 |".to_owned());
    md.push("|---|---:|---:|---:|---:|---:|---:|---|".to_owned());
    let mut live_disk_note = format!(
        "Sys={}GB · Dev={}GB ({})",
        s.live_system_free_gb
            .map_or_else(|| "-".to_owned(), |v| v.to_string()),
        s.live_dev_free_gb
            .map_or_else(|| "-".to_owned(), |v| v.to_string()),
        s.watermark
    );
    if let Some(days) = s.r_days_to_yellow {
        live_disk_note.push_str(&format!(
            " · Dev耗率={}G/d, 预计{days}d触黄线",
            s.r_burn_rate_gb_day.unwrap_or(0.0)
        ));
    }
    md.push(format!(
        "| **磁盘空间 GC** | **{} GB** | {} GB | {} GB | NTFS LZX省 {} GB | {} GB | {} GB | {live_disk_note} |",
        s.cum_disk_gb, s.cum_c_gb, s.cum_r_gb, s.cum_lzx_gb, s.last_24h_disk_gb, s.last_7d_disk_gb
    ));
    md.push(format!(
        "| **内存 / 显存 GC** | **{} GB RAM + {} GB VRAM** | - | - | 孤儿进程={}个 | {} GB | {} GB | 待清理 Safe={}GB / 总={}GB |",
        s.cum_mem_gb,
        s.cum_vram_gb,
        s.orphans_pruned,
        s.last_24h_mem_gb,
        s.last_7d_mem_gb,
        s.pending_safe_gb.map_or_else(|| "-".to_owned(), |v| v.to_string()),
        s.pending_total_gb.map_or_else(|| "-".to_owned(), |v| v.to_string())
    ));
    md.push(String::new());

    let d14_skip = analytics.daily_series.len().saturating_sub(14);
    let daily14 = &analytics.daily_series[d14_skip..];
    if !daily14.is_empty() {
        let lbls: Vec<String> = daily14.iter().map(|d| d.day.clone()).collect();
        let cum_v: Vec<f64> = daily14.iter().map(|d| d.cum_disk_gb).collect();
        let c_fr_v: Vec<f64> = daily14
            .iter()
            .filter_map(|d| d.system_free_end_gb)
            .collect();
        let c_fr_l: Vec<String> = daily14
            .iter()
            .filter(|d| d.system_free_end_gb.is_some())
            .map(|d| d.day.clone())
            .collect();
        let r_fr_v: Vec<f64> = daily14.iter().filter_map(|d| d.dev_free_end_gb).collect();
        let r_fr_l: Vec<String> = daily14
            .iter()
            .filter(|d| d.dev_free_end_gb.is_some())
            .map(|d| d.day.clone())
            .collect();

        md.push("## 2. 趋势曲线与构成可视化 (Trend Curves & Attribution)".to_owned());
        md.push("```text".to_owned());
        md.extend(ascii_line_chart(&AsciiLineChartOpts {
            title: "【曲线 A】累计磁盘空间 GC 回收增长曲线 (Cumulative Disk Reclaimed GB)",
            labels: &lbls,
            values: &cum_v,
            unit: "GB",
            min_val: 0.0,
            threshold_val: None,
            threshold_label: "",
            height: 7,
        }));
        md.push(String::new());
        let max_daily = daily14.iter().map(|d| d.disk_gb).fold(1.0_f64, f64::max);
        md.push("【柱图 B】按日磁盘回收增量对比 (Daily Reclaimed GB: Sys vs Dev)".to_owned());
        for row in daily14 {
            let bar = ascii_bar(row.disk_gb, max_daily, 24);
            md.push(format!(
                "{} │ {bar} {:6.2} GB  (Sys:{:5.2}G | Dev:{:5.2}G | LZX:{:6.1}M)",
                row.day, row.disk_gb, row.c_gb, row.r_gb, row.lzx_mb
            ));
        }
        if r_fr_v.len() >= 2 {
            md.push(String::new());
            md.extend(ascii_line_chart(&AsciiLineChartOpts {
                title: "【曲线 C】Dev Drive 可用空间趋势 (Dev_Free GB · 黄线预警)",
                labels: &r_fr_l,
                values: &r_fr_v,
                unit: "GB",
                min_val: 0.0,
                threshold_val: Some(dev_yellow_gb),
                threshold_label: &dev_yellow_label,
                height: 7,
            }));
        }
        if c_fr_v.len() >= 2 {
            md.push(String::new());
            md.extend(ascii_line_chart(&AsciiLineChartOpts {
                title: "【曲线 D】系统盘可用空间趋势 (Sys_Free GB · 健康线)",
                labels: &c_fr_l,
                values: &c_fr_v,
                unit: "GB",
                min_val: 0.0,
                threshold_val: Some(m1_healthy_gb),
                threshold_label: &m1_healthy_label,
                height: 6,
            }));
        }
        md.push("```".to_owned());
        md.push(String::new());
    }

    md.push("## 3. 可追溯统计表 (Traceable Analytics Tables)".to_owned());
    md.push("### 3.1 按日磁盘与内存 GC 累计统计表".to_owned());
    md.push("| 日期 (UTC) | 当日磁盘回收 | 系统盘回收 | Dev盘回收 | LZX无损省 | 累计磁盘GC | 内存/VRAM释放 | 当日收尾可用 (Sys/Dev) | 次数(D/M) | 追溯标识 |".to_owned());
    md.push("|---|---:|---:|---:|---:|---:|---:|:---:|:---:|---|".to_owned());
    for d in analytics.daily_series.iter().rev() {
        let mv_txt = if d.mem_mb > 0.0 || d.vram_mb > 0.0 {
            format!(
                "{}M / {}M",
                d.mem_mb.round() as i64,
                d.vram_mb.round() as i64
            )
        } else {
            "-".to_owned()
        };
        let cf_t = d
            .system_free_end_gb
            .map_or_else(|| "-".to_owned(), |v| format!("{v}G"));
        let rf_t = d
            .dev_free_end_gb
            .map_or_else(|| "-".to_owned(), |v| format!("{v}G"));
        let tr_t = d
            .traces
            .iter()
            .take(2)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        md.push(format!(
            "| {} | {} GB | {} GB | {} GB | {} MB | **{} GB** | {mv_txt} | {cf_t} / {rf_t} | {}/{} | `{tr_t}` |",
            d.day, d.disk_gb, d.c_gb, d.r_gb, d.lzx_mb, d.cum_disk_gb, d.disk_runs, d.mem_runs
        ));
    }
    md.push(String::new());

    md.push("### 3.2 按清理类别与驱动器归因表".to_owned());
    md.push(
        "| 清理类别 | 领域 | 驱动器 | 累计回收 | 占比 | 次数 | 单次峰值 | 典型目标路径样本 |"
            .to_owned(),
    );
    md.push("|---|---|---|---:|---:|---:|---:|---|".to_owned());
    for c in analytics.by_category.iter().take(18) {
        let drv_s = if !c.drives.is_empty() {
            c.drives.join(",")
        } else if c.realm == "MEM" {
            "MEM".to_owned()
        } else {
            "-".to_owned()
        };
        let sz_s = if c.gb >= 0.1 {
            format!("{} GB", c.gb)
        } else {
            format!("{} MB", c.mb)
        };
        let smp = c
            .samples
            .first()
            .map_or_else(|| "-".to_owned(), |x| format!("`{}`", x.replace('|', "/")));
        md.push(format!(
            "| {} | {} | {drv_s} | **{sz_s}** | {}% | {} | {} MB | {smp} |",
            c.category, c.realm, c.share_pct, c.count, c.max_mb
        ));
    }
    md.push(String::new());

    md.push("### 3.3 按执行器来源分层统计表".to_owned());
    md.push(
        "| 执行来源 | 台账笔数 | 累计磁盘回收 | 系统盘 | Dev盘 | 累计内存回收 | 累计VRAM回收 |"
            .to_owned(),
    );
    md.push("|---|---:|---:|---:|---:|---:|---:|".to_owned());
    for sr in &analytics.by_source {
        md.push(format!(
            "| `{}` | {} | **{} GB** | {} GB | {} GB | {} GB | {} GB |",
            sr.source, sr.runs, sr.disk_gb, sr.c_gb, sr.r_gb, sr.mem_gb, sr.vram_gb
        ));
    }
    md.push(String::new());

    md.push("### 3.4 最近 20 次可执行追溯明细（精确关联 OpId 与原始日志）".to_owned());
    md.push("| UTC 时间 | 来源 / 模式 | 驱动器/域 | 磁盘回收 | 内存/VRAM | 卷水位变化 (Sys / Dev) | Top 清理项 | OpId / 原始日志 |".to_owned());
    md.push("|---|---|---|---:|---:|---|---|---|".to_owned());
    for rr in &analytics.recent_runs {
        let d_val = if rr.disk_mb > 0.0 {
            format!("{:.1} MB", rr.disk_mb)
        } else {
            "-".to_owned()
        };
        let m_val = if rr.mem_mb > 0.0 || rr.vram_mb > 0.0 {
            format!("{:.1}M / {:.1}M", rr.mem_mb, rr.vram_mb)
        } else {
            "-".to_owned()
        };
        let vol_s = if rr.dev_free == "-" {
            format!("Sys:{}", rr.system_free)
        } else {
            format!(r"Sys:{} \| Dev:{}", rr.system_free, rr.dev_free)
        };
        let mut ref_s = if rr.op_id.is_empty() {
            String::new()
        } else {
            format!("`{}`", rr.op_id)
        };
        if !rr.log_ref.is_empty() {
            ref_s = format!("{ref_s} `{}`", rr.log_ref).trim().to_owned();
        }
        md.push(format!(
            "| {} | `{}/{}` | {} | {d_val} | {m_val} | {vol_s} | {} | {ref_s} |",
            rr.ts, rr.source, rr.mode, rr.drives, rr.top_items
        ));
    }
    md.push(String::new());

    md.push("## 4. 趋势结论与 Agent 解析契约 (Insights & Machine Contract)".to_owned());
    if analytics.insights.is_empty() {
        md.push(
            "- **[S0_INFO | GC-OK]** 当前累计统计与卷水位健康，无待紧急干预的溢出风险。".to_owned(),
        );
    } else {
        for ins in &analytics.insights {
            let cp = if ins.cmd.is_empty() {
                String::new()
            } else {
                format!(" ｜ 命令：`{}`", ins.cmd)
            };
            md.push(format!(
                "- **[{} | {}]** {}{cp}",
                ins.sev, ins.code, ins.msg
            ));
        }
    }
    md.push(format!(
        "- **机读契约与产物**：紧凑 CLI 入口 `{} report gc --agent-summary` ｜ JSON `{}` ｜ 台账 `{}`",
        maint_core::discovery::maint_exe_display(),
        json_path.display(),
        ledger_path.display()
    ));
    write_atomic_utf8(&md_path, &format!("{}\n", md.join("\n")))?;

    Ok(BuiltGcTrendReport {
        analytics,
        json_path,
        md_path,
        ledger_path,
    })
}

/// Compact JSON summary matching `Invoke-GcReport.ps1 -AgentSummary`.
#[must_use]
pub fn format_gc_agent_summary(built: &BuiltGcTrendReport) -> String {
    let an = &built.analytics;
    let d14_skip = an.daily_series.len().saturating_sub(14);
    let daily: Vec<Value> = an.daily_series[d14_skip..]
        .iter()
        .map(|d| {
            json!({
                "day": d.day, "diskGb": d.disk_gb, "cGb": d.c_gb, "rGb": d.r_gb,
                "lzxMb": d.lzx_mb, "cumGb": d.cum_disk_gb, "memVramG": d.cum_mem_vram_gb,
                "sysFreeG": d.system_free_end_gb, "devFreeG": d.dev_free_end_gb,
            })
        })
        .collect();
    let top_cats: Vec<Value> = an
        .by_category
        .iter()
        .take(8)
        .map(|c| {
            json!({
                "cat": c.category, "realm": c.realm, "gb": c.gb, "pct": c.share_pct, "cnt": c.count
            })
        })
        .collect();
    serde_json::to_string(&json!({
        "v": an.schema_version,
        "ts": an.generated_at,
        "contract": an.contract,
        "summary": an.summary,
        "byDrive": an.by_drive,
        "bySource": an.by_source,
        "topCats": top_cats,
        "daily": daily,
        "insights": an.insights,
        "reports": {
            "json": built.json_path.display().to_string(),
            "md": built.md_path.display().to_string(),
            "ledger": built.ledger_path.display().to_string(),
        }
    }))
    .unwrap_or_default()
}
