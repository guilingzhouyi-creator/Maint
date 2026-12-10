use super::trend_io::{
    ols_slope_per_hour, parse_trend_row, read_jsonl_safe, read_trend_pts_fast,
    read_trend_pts_windowed, resolve_boot_segment,
};
use super::types::{McSlopes, McSpikeRecord, McSummary, McThresholds, MemCacheAnalytics, TrendPt};
use crate::shared::{val_f64, val_str, val_str_arr};
use chrono::{Duration, Utc};
use maint_core::config::Policy;
use maint_core::error::Result;
use maint_core::logging::parse_utc_datetime as parse_utc_flex;
use maint_core::math::{quantile, round_n};
use serde_json::Value;
use std::path::Path;

/// Analyze OS memory, CopyRead/SoftFault cache curves & continuous-boot OLS slopes (`Get-MaintMemCacheAnalytics`).
pub fn get_maint_mem_cache_analytics(
    out_dir: &Path,
    main_dir: &Path,
    hours: i64,
    recent_spikes_limit: usize,
    live_sample: Option<&Value>,
) -> Result<MemCacheAnalytics> {
    let outp = maint_core::OutPaths::new(out_dir);
    let pol = maint_core::pool::global_policy_pool()
        .snapshot_for(main_dir)
        .map(|s| s.policy)
        .unwrap_or_else(|_| std::sync::Arc::new(Policy::default()));
    let cfg = McThresholds::from_policy(&pol);

    let now_utc = Utc::now();
    let eff_hours = if hours <= 0 { 168 } else { hours };
    let cutoff_utc = now_utc - Duration::hours(eff_hours);

    let mut all_trend: Vec<TrendPt> =
        read_trend_pts_windowed(&outp.runtime_trend(), &cfg, Some(cutoff_utc));
    let raw_hist = read_jsonl_safe(&outp.history_metrics());
    let raw_spike = maint_core::store::RollingStore::<Value>::new(outp.resource_spikes(), 0)
        .read_tail_until(10_000, |v| {
            val_str(v, "ts")
                .and_then(|s| parse_utc_flex(&s))
                .is_some_and(|dt| dt < cutoff_utc)
        });
    let raw_boot =
        maint_core::store::RollingStore::<Value>::new(outp.boot_snapshots(), 0).read_tail(32);

    let elev_snap: Option<Value> = std::fs::read_to_string(outp.elevated_snapshot())
        .ok()
        .and_then(|s| serde_json::from_str(maint_core::strip_utf8_bom(&s)).ok());

    if let Some(ls) = live_sample {
        if let Some(mut pt) = parse_trend_row(ls, &cfg) {
            let gap_ok = all_trend
                .last()
                .is_none_or(|prev| (pt.dt - prev.dt).num_seconds() >= 15);
            if gap_ok {
                if ls.get("copyActive").is_none() {
                    pt.copy_active = Some(true);
                    pt.likely_active_copy = true;
                    pt.high_ops_copy = pt.copy_hit_pct.is_some();
                }
                all_trend.push(pt);
            }
        }
    }

    if !all_trend.is_sorted_by_key(|p| p.ts.as_str()) {
        all_trend.sort_by(|a, b| a.ts.cmp(&b.ts));
    }
    let mut win_start = all_trend.partition_point(|p| p.dt < cutoff_utc);
    if win_start >= all_trend.len() && !all_trend.is_empty() {
        // Fallback when all recorded points predate `cutoff_utc`: re-read with full top3 vectors.
        all_trend = read_trend_pts_fast(&outp.runtime_trend(), &cfg);
        if !all_trend.is_sorted_by_key(|p| p.ts.as_str()) {
            all_trend.sort_by(|a, b| a.ts.cmp(&b.ts));
        }
        win_start = 0;
    }
    let win_trend: &[TrendPt] = &all_trend[win_start..];

    // Spikes
    let mut all_spikes: Vec<McSpikeRecord> = Vec::new();
    for sp in &raw_spike {
        let Some(dt) = val_str(sp, "ts").and_then(|s| parse_utc_flex(&s)) else {
            continue;
        };
        let Some(mem) = sp.get("mem") else { continue };
        let rt_list = mem
            .get("topRuntime")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        let top_arr: Vec<String> = rt_list
            .iter()
            .take(3)
            .map(|r| {
                let fnm = val_str(r, "family").unwrap_or_default();
                let pm = val_f64(r, "privMb").unwrap_or(0.0).round() as i64;
                format!("{fnm}({pm}M)")
            })
            .collect();
        let s_hit = val_f64(mem, "copyHitDeltaPct");
        let s_io = val_str_arr(mem, "topIo3")
            .into_iter()
            .take(2)
            .collect::<Vec<_>>()
            .join(", ");
        let sp_com = val_f64(mem, "commitPct").unwrap_or(0.0);
        let sp_sb = val_f64(mem, "standbyGb");
        let sp_free = val_f64(mem, "freeGb");
        let sp_rep = val_f64(mem, "repurposedSec");
        let sp_benign = sp_sb.is_some_and(|s| s >= cfg.cold_sb_min_gb)
            && sp_free.is_none_or(|f| f >= cfg.cold_sb_min_gb)
            && sp_com < cfg.commit_warn_pct
            && sp_rep.is_none_or(|r| r < cfg.rep_thrash_lim);
        all_spikes.push(McSpikeRecord {
            ts: dt.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
            dt,
            day: dt.format("%Y-%m-%d").to_string(),
            hour_key: dt.format("%Y-%m-%dT%H").to_string(),
            source: val_str(sp, "source").unwrap_or_else(|| "audit".to_owned()),
            triggers: val_str_arr(sp, "triggers"),
            used_gb: val_f64(mem, "usedGb").unwrap_or(0.0),
            commit_pct: sp_com,
            standby_gb: sp_sb,
            free_gb: sp_free,
            pages_in_sec: val_f64(mem, "pagesInSec"),
            copy_hit_pct: s_hit,
            soft_hit_pct: val_f64(mem, "softHitPct"),
            repurposed_sec: sp_rep,
            regime: val_str(mem, "regime").unwrap_or_default(),
            is_benign_cold: sp_benign,
            top_procs: top_arr.join(", "),
            top_io: s_io,
            top_raw: rt_list,
        });
    }
    all_spikes.sort_by(|a, b| a.ts.cmp(&b.ts));
    let win_spikes: Vec<&McSpikeRecord> =
        all_spikes.iter().filter(|s| s.dt >= cutoff_utc).collect();
    let cache_miss_win: Vec<&McSpikeRecord> = win_spikes
        .iter()
        .copied()
        .filter(|s| s.triggers.iter().any(|t| t == "CACHE_MISS") && !s.is_benign_cold)
        .collect();
    let mem_spikes_cnt = win_spikes
        .iter()
        .filter(|s| s.triggers.iter().any(|t| t == "MEM"))
        .count();

    // Window KPIs (single-pass mode tally + scalar/quantile accumulation without extra Vec<&TrendPt> buffers)
    let mut exact_active_cnt = 0usize;
    let mut high_ops_cnt = 0usize;
    let mut heuristic_cnt = 0usize;
    let mut low_ops_filtered_cnt = 0usize;
    for p in win_trend {
        if p.copy_active == Some(true) && p.copy_hit_pct.is_some() {
            exact_active_cnt += 1;
            if !p.high_ops_copy {
                low_ops_filtered_cnt += 1;
            }
        }
        if p.high_ops_copy {
            high_ops_cnt += 1;
        }
        if p.likely_active_copy && p.copy_hit_pct.is_some() {
            heuristic_cnt += 1;
        }
    }
    #[derive(Clone, Copy)]
    enum ActiveBasisMode {
        HighOps,
        Exact,
        Heuristic,
    }
    let (active_basis, basis_mode, active_cap) = if high_ops_cnt >= 3 {
        ("ops_gated_delta", ActiveBasisMode::HighOps, high_ops_cnt)
    } else if exact_active_cnt >= 3 {
        ("exact_delta", ActiveBasisMode::Exact, exact_active_cnt)
    } else {
        ("heuristic", ActiveBasisMode::Heuristic, heuristic_cnt)
    };

    #[derive(Default)]
    pub(super) struct ScalarAcc {
        sum: f64,
        min: f64,
        max: f64,
        cnt: usize,
    }
    impl ScalarAcc {
        #[inline]
        pub(super) fn push(&mut self, v: f64) {
            if self.cnt == 0 {
                self.min = v;
                self.max = v;
            } else {
                self.min = self.min.min(v);
                self.max = self.max.max(v);
            }
            self.sum += v;
            self.cnt += 1;
        }
        #[inline]
        pub(super) fn avg_opt(&self, digits: i32) -> Option<f64> {
            (self.cnt > 0).then(|| round_n(self.sum / self.cnt as f64, digits))
        }
        #[inline]
        pub(super) fn min_opt(&self, digits: i32) -> Option<f64> {
            (self.cnt > 0).then(|| round_n(self.min, digits))
        }
        #[inline]
        pub(super) fn max_opt(&self, digits: i32) -> Option<f64> {
            (self.cnt > 0).then(|| round_n(self.max, digits))
        }
    }

    let mut active_hits: Vec<f64> = Vec::with_capacity(active_cap);
    let mut act_acc = ScalarAcc::default();
    let mut low_copy_hit_cnt = 0usize;
    let mut active_copy_samples = 0usize;

    let mut soft_hits: Vec<f64> = Vec::with_capacity(win_trend.len());
    let mut soft_acc = ScalarAcc::default();
    let mut used_acc = ScalarAcc::default();
    let mut commit_acc = ScalarAcc::default();
    let mut sb_acc = ScalarAcc::default();
    let mut sb_real_acc = ScalarAcc::default();
    let mut cold_boot_sb_cnt = 0usize;
    let mut fz_acc = ScalarAcc::default();
    let mut pin_acc = ScalarAcc::default();
    let mut comp_acc = ScalarAcc::default();
    let mut sys_cache_acc = ScalarAcc::default();
    let mut rep_acc = ScalarAcc::default();
    let mut hard_fault_cnt = 0usize;
    let mut sb_squeeze_cnt = 0usize;

    for p in win_trend {
        let is_active_sample = match basis_mode {
            ActiveBasisMode::HighOps => p.high_ops_copy,
            ActiveBasisMode::Exact => p.copy_active == Some(true) && p.copy_hit_pct.is_some(),
            ActiveBasisMode::Heuristic => p.likely_active_copy && p.copy_hit_pct.is_some(),
        };
        if is_active_sample {
            active_copy_samples += 1;
            if let Some(v) = p.copy_hit_pct {
                active_hits.push(v);
                act_acc.push(v);
                if v < cfg.copy_warn_pct {
                    low_copy_hit_cnt += 1;
                }
            }
        }
        if let Some(v) = p.soft_hit_pct {
            soft_hits.push(v);
            soft_acc.push(v);
        }
        used_acc.push(p.used_gb);
        commit_acc.push(p.commit_pct);
        if let Some(sb) = p.standby_gb {
            sb_acc.push(sb);
            if !p.is_cold_empty {
                sb_real_acc.push(sb);
            }
        }
        if p.is_cold_empty {
            cold_boot_sb_cnt += 1;
        }
        if let Some(fz) = p.free_zero_gb {
            fz_acc.push(fz);
        }
        pin_acc.push(p.pages_in_sec);
        comp_acc.push(p.comp_mb);
        if let Some(sc) = p.sys_cache_mb {
            sys_cache_acc.push(sc);
        }
        if let Some(rp) = p.repurposed_sec {
            rep_acc.push(rp);
        }
        if p.pages_in_sec >= cfg.cm_pages_warn {
            hard_fault_cnt += 1;
        }
        if p.is_sb_squeezed {
            sb_squeeze_cnt += 1;
        }
    }

    let avg_active_copy_hit = act_acc.avg_opt(1);
    let p10_copy_hit = quantile(&active_hits, 0.10);
    let min_copy_hit = act_acc.min_opt(1);
    let avg_soft_hit = soft_acc.avg_opt(1);
    let p10_soft_hit = quantile(&soft_hits, 0.10);
    let avg_used_gb = used_acc.avg_opt(2);
    let max_used_gb = used_acc.max_opt(2);
    let avg_commit_pct = commit_acc.avg_opt(1);
    let max_commit_pct = commit_acc.max_opt(1);
    let avg_standby_gb = sb_acc.avg_opt(2);
    let min_standby_gb = sb_real_acc.min_opt(2).or_else(|| sb_acc.min_opt(2));
    let min_fz_gb = fz_acc.min_opt(2);
    let max_pages_in = pin_acc.max_opt(1).unwrap_or(0.0);
    let avg_pages_in = pin_acc.avg_opt(1).unwrap_or(0.0);
    let avg_comp_mb = comp_acc.avg_opt(1).unwrap_or(0.0);
    let avg_sys_cache = sys_cache_acc.avg_opt(1);
    let max_rep_sec = rep_acc.max_opt(1);

    let latest_pt = all_trend.last();
    let seg6h = resolve_boot_segment(&all_trend, 6);
    let seg2h = resolve_boot_segment(&all_trend, 2);
    let used_slope_6h = ols_slope_per_hour(seg6h, |p| Some(p.used_gb));
    let commit_slope_6h = ols_slope_per_hour(seg6h, |p| Some(p.commit_pct));
    let sb_slope_6h = ols_slope_per_hour(seg6h, |p| p.standby_gb);
    let used_slope_2h = ols_slope_per_hour(seg2h, |p| Some(p.used_gb));
    let commit_slope_2h = ols_slope_per_hour(seg2h, |p| Some(p.commit_pct));
    let sb_slope_2h = ols_slope_per_hour(seg2h, |p| p.standby_gb);
    let eff_commit_slope = commit_slope_2h.or(commit_slope_6h);
    let eff_sb_slope = sb_slope_2h.or(sb_slope_6h);

    let mut is_tail_recovering = false;
    if let (Some(lp), true) = (latest_pt, seg2h.len() >= 4) {
        let peak_used = seg2h.iter().map(|p| p.used_gb).fold(0.0_f64, f64::max);
        let tail_start = seg2h.len().saturating_sub((seg2h.len() / 2).clamp(3, 7));
        let tail_used_delta = lp.used_gb - seg2h[tail_start].used_gb;
        let tail_sb_delta = match (lp.standby_gb, seg2h[tail_start].standby_gb) {
            (Some(a), Some(b)) => a - b,
            _ => 0.0,
        };
        if (peak_used - lp.used_gb >= 1.5 && tail_used_delta <= 0.3)
            || (tail_used_delta <= -0.25 && tail_sb_delta >= 0.25)
        {
            is_tail_recovering = true;
        }
    }

    let hours_to_commit_80 = latest_pt.and_then(|lp| {
        let sc = eff_commit_slope?;
        if !is_tail_recovering
            && sc >= 0.8
            && lp.commit_pct < cfg.commit_warn_pct
            && (lp.commit_pct >= 65.0 || sc >= 6.0)
        {
            Some(round_n((cfg.commit_warn_pct - lp.commit_pct) / sc, 1))
        } else {
            None
        }
    });
    let hours_to_standby_4 = latest_pt.and_then(|lp| {
        let sb = lp.standby_gb?;
        let ss = eff_sb_slope?;
        if !is_tail_recovering
            && !lp.is_cold_empty
            && ss <= -0.25
            && sb > cfg.sb_warn_gb
            && (sb < 9.0 || ss <= -2.0)
        {
            Some(round_n((sb - cfg.sb_warn_gb) / ss.abs(), 1))
        } else {
            None
        }
    });

    let ser = super::series::build_series_and_drivers(
        win_trend,
        &all_trend,
        &win_spikes,
        &raw_hist,
        raw_boot,
        active_basis,
        &cfg,
    );
    let top_drivers = ser.top_drivers;
    let hourly_series = ser.hourly_series;
    let daily_series = ser.daily_series;
    let boot_baseline = ser.boot_baseline;

    let ins_out = super::insights::build_insights_and_verdict(&super::insights::InsightsInput {
        now_utc,
        all_trend: &all_trend,
        elev_snap: elev_snap.as_ref(),
        cache_miss_win: &cache_miss_win,
        latest_pt,
        max_rep_sec,
        sb_squeeze_cnt,
        max_pages_in,
        avg_active_copy_hit,
        p10_copy_hit,
        low_copy_hit_cnt,
        avg_soft_hit,
        min_standby_gb,
        top_drivers: &top_drivers,
        hours_to_standby_4,
        eff_sb_slope,
        hours_to_commit_80,
        used_slope_2h,
        eff_commit_slope,
        is_tail_recovering,
        cfg: &cfg,
    });
    let insights = ins_out.insights;
    let verdict = ins_out.verdict;
    let healthy = ins_out.healthy;
    let next_actions = ins_out.next_actions;
    let max_pages_in_2h = ins_out.max_pages_in_2h;
    let min_standby_2h = ins_out.min_standby_2h;
    let recent_2h_cache_miss = ins_out.recent_2h_cache_miss;
    let thrash_in_2h = ins_out.thrash_in_2h;
    let mut recent_spikes_out: Vec<McSpikeRecord> = win_spikes.into_iter().cloned().collect();
    recent_spikes_out.sort_by(|a, b| b.ts.cmp(&a.ts));
    recent_spikes_out.truncate(recent_spikes_limit);

    Ok(MemCacheAnalytics {
        schema_version: "1.0".to_owned(),
        generated_at: now_utc.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        contract: "tz=UTC-ISO8601; units=%/GB/MB/perSec/h; activeCopyHit=CopyReadDelta>=20ops/s; softFaultHit=Trans/(Trans+PageReads); slopes=OLS-cont-boot".to_owned(),
        window_hours: eff_hours,
        verdict,
        healthy,
        summary: McSummary {
            total_trend_samples: all_trend.len(),
            window_samples: win_trend.len(),
            active_copy_samples,
            idle_copy_samples: win_trend.len().saturating_sub(active_copy_samples),
            low_ops_filtered_samples: low_ops_filtered_cnt,
            active_hit_basis: active_basis.to_owned(),
            avg_active_copy_hit_pct: avg_active_copy_hit,
            p10_active_copy_hit_pct: p10_copy_hit,
            min_active_copy_hit_pct: min_copy_hit,
            low_copy_hit_count: low_copy_hit_cnt,
            latest_boot_copy_hit_pct: latest_pt.and_then(|p| p.copy_boot_pct),
            soft_samples: soft_hits.len(),
            avg_soft_fault_hit_pct: avg_soft_hit,
            p10_soft_fault_hit_pct: p10_soft_hit,
            latest_boot_soft_hit_pct: latest_pt.and_then(|p| p.soft_boot_pct),
            avg_used_gb,
            max_used_gb,
            latest_used_gb: latest_pt.map(|p| p.used_gb),
            avg_commit_pct,
            max_commit_pct,
            latest_commit_pct: latest_pt.map(|p| p.commit_pct),
            avg_standby_gb,
            min_standby_gb,
            latest_standby_gb: latest_pt.and_then(|p| p.standby_gb),
            min_free_zero_gb: min_fz_gb,
            avg_sys_cache_mb: avg_sys_cache,
            avg_comp_mb,
            avg_pages_in_sec: avg_pages_in,
            max_pages_in_sec: max_pages_in,
            max_pages_in_sec_2h: max_pages_in_2h,
            min_standby_gb_2h: min_standby_2h,
            hard_fault_count: hard_fault_cnt,
            standby_squeeze_count: sb_squeeze_cnt,
            cold_boot_standby_points: cold_boot_sb_cnt,
            max_repurposed_sec: max_rep_sec,
            cache_miss_spikes_24h: cache_miss_win.len(),
            mem_spikes_24h: mem_spikes_cnt,
            recent_2h_cache_miss,
            recent_2h_thrash: thrash_in_2h,
            latest_regime: latest_pt.map_or_else(|| "UNKNOWN".to_owned(), |p| p.regime.as_ref().to_owned()),
        },
        slopes: McSlopes {
            used_slope_2h_gb_h: used_slope_2h,
            used_slope_6h_gb_h: used_slope_6h,
            commit_slope_2h_pct_h: commit_slope_2h,
            commit_slope_6h_pct_h: commit_slope_6h,
            standby_slope_2h_gb_h: sb_slope_2h,
            standby_slope_6h_gb_h: sb_slope_6h,
            hours_to_commit_80,
            hours_to_standby_4gb: hours_to_standby_4,
        },
        hourly_series,
        daily_series,
        top_drivers,
        recent_spikes: recent_spikes_out,
        boot_baseline,
        insights,
        next_actions,
    })
}
