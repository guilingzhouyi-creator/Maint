use super::trend_io::avg_opt;
use super::types::{
    DailyMcPoint, HourlyMcPoint, McBootBaseline, McDriver, McSpikeRecord, McThresholds, TrendPt,
};
use crate::charts::{parse_utc_flex, quantile, round_n, val_f64, val_str};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};

pub(super) struct SeriesOutput {
    pub top_drivers: Vec<McDriver>,
    pub hourly_series: Vec<HourlyMcPoint>,
    pub daily_series: Vec<DailyMcPoint>,
    pub boot_baseline: Vec<McBootBaseline>,
}

pub(super) fn build_series_and_drivers(
    win_trend: &[&TrendPt],
    all_trend: &[TrendPt],
    win_spikes: &[&McSpikeRecord],
    raw_hist: &[Value],
    raw_boot: Vec<Value>,
    active_basis: &str,
    cfg: &McThresholds,
) -> SeriesOutput {
    // Top drivers
    struct DrvAcc {
        family: String,
        trend_hits: usize,
        spike_hits: usize,
        low_hit_hits: usize,
        sum_mb: f64,
        max_mb: f64,
    }
    let mut drv_acc: maint_core::FastHashMap<String, DrvAcc> = maint_core::FastHashMap::default();
    let mut row_fam_sum: maint_core::FastHashMap<&str, f64> = maint_core::FastHashMap::default();
    for pt in win_trend {
        row_fam_sum.clear();
        for tok in &pt.top3 {
            if let Some((head, mb_s)) = tok.rsplit_once(':') {
                if let Some((fam, _)) = head.split_once('#') {
                    if let Ok(mv) = mb_s.trim_end_matches('M').parse::<f64>() {
                        *row_fam_sum.entry(fam).or_insert(0.0) += mv;
                    }
                }
            }
        }
        for ftok in &pt.top_fam3 {
            if let Some((fam, mb_s)) = ftok.split_once(':') {
                if !fam.contains('#') {
                    if let Ok(mv) = mb_s.trim_end_matches('M').parse::<f64>() {
                        let e = row_fam_sum.entry(fam).or_insert(0.0);
                        if mv > *e {
                            *e = mv;
                        }
                    }
                }
            }
        }
        let active_low = (pt.high_ops_copy || (pt.copy_active.is_none() && pt.likely_active_copy))
            && pt.copy_hit_pct.is_some_and(|h| h < cfg.copy_warn_pct);
        for (&fk, &val_mb) in &row_fam_sum {
            let da = if let Some(existing) = drv_acc.get_mut(fk) {
                existing
            } else {
                drv_acc.entry(fk.to_owned()).or_insert_with(|| DrvAcc {
                    family: fk.to_owned(),
                    trend_hits: 0,
                    spike_hits: 0,
                    low_hit_hits: 0,
                    sum_mb: 0.0,
                    max_mb: 0.0,
                })
            };
            da.trend_hits += 1;
            da.sum_mb += val_mb;
            if val_mb > da.max_mb {
                da.max_mb = val_mb;
            }
            if active_low {
                da.low_hit_hits += 1;
            }
        }
    }
    for sp in win_spikes {
        let mut sp_fam: HashMap<String, f64> = HashMap::new();
        for trp in &sp.top_raw {
            let fnm = val_str(trp, "family")
                .filter(|s| !s.is_empty())
                .or_else(|| val_str(trp, "name"))
                .unwrap_or_default();
            if fnm.is_empty() {
                continue;
            }
            let pm = val_f64(trp, "privMb").unwrap_or(0.0);
            *sp_fam.entry(fnm).or_insert(0.0) += pm;
        }
        for (fk, val_mb) in sp_fam {
            let da = drv_acc.entry(fk.clone()).or_insert_with(|| DrvAcc {
                family: fk,
                trend_hits: 0,
                spike_hits: 0,
                low_hit_hits: 0,
                sum_mb: 0.0,
                max_mb: 0.0,
            });
            da.spike_hits += 1;
            if val_mb > da.max_mb {
                da.max_mb = val_mb;
            }
        }
    }
    let mut drv_vals: Vec<DrvAcc> = drv_acc.into_values().collect();
    drv_vals.sort_by(|a, b| {
        let sa = a.spike_hits * 5 + a.low_hit_hits * 3 + a.trend_hits;
        let sb = b.spike_hits * 5 + b.low_hit_hits * 3 + b.trend_hits;
        sb.cmp(&sa).then_with(|| b.max_mb.total_cmp(&a.max_mb))
    });
    let top_drivers: Vec<McDriver> = drv_vals
        .into_iter()
        .take(10)
        .map(|d| {
            let avg_mb = if d.trend_hits > 0 {
                round_n(d.sum_mb / d.trend_hits as f64, 1)
            } else {
                round_n(d.max_mb, 1)
            };
            McDriver {
                family: d.family,
                trend_hits: d.trend_hits,
                spike_hits: d.spike_hits,
                low_hit_hits: d.low_hit_hits,
                avg_priv_mb: avg_mb,
                max_priv_mb: round_n(d.max_mb, 1),
                presence_pct: if win_trend.is_empty() {
                    0.0
                } else {
                    round_n(d.trend_hits as f64 / win_trend.len() as f64 * 100.0, 1)
                },
            }
        })
        .collect();

    // Hourly 24h aggregation
    let mut spike_by_hour: HashMap<String, usize> = HashMap::new();
    for sp in win_spikes {
        *spike_by_hour.entry(sp.hour_key.clone()).or_insert(0) += 1;
    }
    let mut hourly_map: BTreeMap<String, Vec<&TrendPt>> = BTreeMap::new();
    for pt in win_trend {
        hourly_map.entry(pt.hour_key.clone()).or_default().push(pt);
    }
    let hourly_keys: Vec<String> = hourly_map.keys().cloned().collect();
    let skip_h = hourly_keys.len().saturating_sub(24);
    let mut hourly_series = Vec::new();
    for hk in hourly_keys.into_iter().skip(skip_h) {
        let grp = &hourly_map[&hk];
        #[derive(Default)]
        struct HrAcc {
            sum: f64,
            min: f64,
            max: f64,
            cnt: usize,
        }
        impl HrAcc {
            #[inline]
            fn push(&mut self, v: f64) {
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
            fn avg(&self, d: i32) -> Option<f64> {
                (self.cnt > 0).then(|| round_n(self.sum / self.cnt as f64, d))
            }
            #[inline]
            fn min(&self, d: i32) -> Option<f64> {
                (self.cnt > 0).then(|| round_n(self.min, d))
            }
            #[inline]
            fn max(&self, d: i32) -> Option<f64> {
                (self.cnt > 0).then(|| round_n(self.max, d))
            }
        }

        let mut high_ops_h: Vec<f64> = Vec::with_capacity(grp.len());
        let mut exact_act_h: Vec<f64> = Vec::with_capacity(grp.len());
        let mut all_copy = HrAcc::default();
        let mut soft = HrAcc::default();
        let mut sb = HrAcc::default();
        let mut sb_real = HrAcc::default();
        let mut fz = HrAcc::default();
        let mut used = HrAcc::default();
        let mut commit = HrAcc::default();
        let mut pin = HrAcc::default();
        let mut comp = HrAcc::default();
        let mut reg_cnts: HashMap<&str, usize> = HashMap::new();
        let mut drv_cnts: HashMap<&str, usize> = HashMap::new();

        for p in grp {
            if let Some(ch) = p.copy_hit_pct {
                all_copy.push(ch);
                if p.high_ops_copy {
                    high_ops_h.push(ch);
                }
                if p.copy_active == Some(true) || (p.copy_active.is_none() && p.likely_active_copy)
                {
                    exact_act_h.push(ch);
                }
            }
            if let Some(v) = p.soft_hit_pct {
                soft.push(v);
            }
            if let Some(v) = p.standby_gb {
                sb.push(v);
                if !p.is_cold_empty {
                    sb_real.push(v);
                }
            }
            if let Some(v) = p.free_zero_gb {
                fz.push(v);
            }
            used.push(p.used_gb);
            commit.push(p.commit_pct);
            pin.push(p.pages_in_sec);
            comp.push(p.comp_mb);

            *reg_cnts.entry(p.regime.as_str()).or_insert(0) += 1;
            if let Some(first_f) = p.top_fam3.first().and_then(|s| s.split(':').next()) {
                if !first_f.contains('#') {
                    *drv_cnts.entry(first_f).or_insert(0) += 1;
                    continue;
                }
            }
            if let Some(first_p) = p.top3.first().and_then(|s| s.split('#').next()) {
                *drv_cnts.entry(first_p).or_insert(0) += 1;
            }
        }
        let act_h = if !high_ops_h.is_empty() {
            &high_ops_h
        } else {
            &exact_act_h
        };
        let act_h_cnt = if active_basis == "ops_gated_delta" {
            high_ops_h.len()
        } else {
            exact_act_h.len()
        };
        let h_copy_avg = avg_opt(act_h, 1).or_else(|| all_copy.avg(1));
        let h_copy_p10 = if !act_h.is_empty() {
            quantile(act_h, 0.10)
        } else {
            h_copy_avg
        };
        let dom_reg = reg_cnts
            .into_iter()
            .max_by_key(|kv| kv.1)
            .map(|(k, _)| k.to_owned())
            .unwrap_or_default();
        let top_drv = drv_cnts
            .into_iter()
            .max_by_key(|kv| kv.1)
            .map(|(k, _)| k.to_owned())
            .unwrap_or_else(|| "-".to_owned());

        hourly_series.push(HourlyMcPoint {
            hour: hk,
            label: grp[0].hour_label.clone(),
            samples: grp.len(),
            active_copy_cnt: act_h_cnt,
            avg_copy_hit_pct: h_copy_avg,
            p10_copy_hit_pct: h_copy_p10,
            avg_soft_hit_pct: soft.avg(1),
            avg_used_gb: used.avg(2).unwrap_or(0.0),
            max_used_gb: used.max(2).unwrap_or(0.0),
            avg_commit_pct: commit.avg(1).unwrap_or(0.0),
            avg_standby_gb: sb.avg(2),
            min_standby_gb: sb_real.min(2).or_else(|| sb.min(2)),
            min_free_zero_gb: fz.min(2),
            max_pages_in_sec: pin.max(1).unwrap_or(0.0),
            avg_comp_mb: comp.avg(0).unwrap_or(0.0),
            spike_cnt: *spike_by_hour.get(&grp[0].hour_key).unwrap_or(&0),
            dominant_regime: dom_reg,
            top_driver: top_drv,
        });
    }

    // Daily multi-day fusion
    struct DayAcc {
        trend_cnt: usize,
        hist_cnt: usize,
        active_copy_cnt: usize,
        low_hit_cnt: usize,
        hard_fault_cnt: usize,
        copy_sum: f64,
        soft_cnt: usize,
        soft_sum: f64,
        used_sum: f64,
        used_max: f64,
        commit_sum: f64,
        sb_min: f64,
        sb_min_real: f64,
        max_pin: f64,
        boot_core: Option<f64>,
    }
    impl Default for DayAcc {
        fn default() -> Self {
            Self {
                trend_cnt: 0,
                hist_cnt: 0,
                active_copy_cnt: 0,
                low_hit_cnt: 0,
                hard_fault_cnt: 0,
                copy_sum: 0.0,
                soft_cnt: 0,
                soft_sum: 0.0,
                used_sum: 0.0,
                used_max: 0.0,
                commit_sum: 0.0,
                sb_min: 9999.0,
                sb_min_real: 9999.0,
                max_pin: 0.0,
                boot_core: None,
            }
        }
    }
    let mut day_map: BTreeMap<String, DayAcc> = BTreeMap::new();
    for pt in all_trend {
        let dm = day_map.entry(pt.day.clone()).or_default();
        dm.trend_cnt += 1;
        dm.used_sum += pt.used_gb;
        if pt.used_gb > dm.used_max {
            dm.used_max = pt.used_gb;
        }
        dm.commit_sum += pt.commit_pct;
        if let Some(sb) = pt.standby_gb {
            if sb < dm.sb_min {
                dm.sb_min = sb;
            }
            if !pt.is_cold_empty && sb < dm.sb_min_real {
                dm.sb_min_real = sb;
            }
        }
        if pt.pages_in_sec > dm.max_pin {
            dm.max_pin = pt.pages_in_sec;
        }
        if pt.pages_in_sec >= cfg.cm_pages_warn {
            dm.hard_fault_cnt += 1;
        }
        if (pt.high_ops_copy || (pt.copy_active.is_none() && pt.likely_active_copy))
            && pt.copy_hit_pct.is_some()
        {
            if let Some(ch) = pt.copy_hit_pct {
                dm.active_copy_cnt += 1;
                dm.copy_sum += ch;
                if ch < cfg.copy_warn_pct {
                    dm.low_hit_cnt += 1;
                }
            }
        }
        if let Some(sh) = pt.soft_hit_pct {
            dm.soft_cnt += 1;
            dm.soft_sum += sh;
        }
    }
    for hm in raw_hist {
        let Some(hdt) = val_str(hm, "ts").and_then(|s| parse_utc_flex(&s)) else {
            continue;
        };
        let dm = day_map
            .entry(hdt.format("%Y-%m-%d").to_string())
            .or_default();
        dm.hist_cnt += 1;
        let h_used = val_f64(hm, "memUsedGb");
        if let Some(mu) = h_used {
            if dm.trend_cnt == 0 {
                dm.used_sum += mu;
            }
            if mu > dm.used_max {
                dm.used_max = mu;
            }
        }
        if let Some(cp) = val_f64(hm, "commitPct") {
            if dm.trend_cnt == 0 {
                dm.commit_sum += cp;
            }
        }
        let sbv = val_f64(hm, "standbyGb");
        let fzv = val_f64(hm, "freeZeroGb");
        let hm_cold = sbv.is_some_and(|s| s < cfg.sb_warn_gb)
            && (fzv.is_some_and(|f| f >= cfg.sb_max_fz_gb)
                || (fzv.is_none() && h_used.is_some_and(|u| u < 12.0)));
        if let Some(s) = sbv {
            if s < dm.sb_min {
                dm.sb_min = s;
            }
            if !hm_cold && s < dm.sb_min_real {
                dm.sb_min_real = s;
            }
        }
        if let Some(pin) = val_f64(hm, "pagesInSec") {
            if pin > dm.max_pin {
                dm.max_pin = pin;
            }
        }
        if let Some(cb) = val_f64(hm, "coreBootPrivGb") {
            dm.boot_core = Some(cb);
        }
    }

    let daily_series: Vec<DailyMcPoint> = day_map
        .into_iter()
        .map(|(day, dm)| {
            let denom_u = if dm.trend_cnt > 0 {
                dm.trend_cnt
            } else {
                dm.hist_cnt.max(1)
            };
            DailyMcPoint {
                day,
                samples: dm.trend_cnt + dm.hist_cnt,
                trend_samples: dm.trend_cnt,
                active_copy_cnt: dm.active_copy_cnt,
                avg_copy_hit_pct: if dm.active_copy_cnt > 0 {
                    Some(round_n(dm.copy_sum / dm.active_copy_cnt as f64, 1))
                } else {
                    None
                },
                avg_soft_hit_pct: if dm.soft_cnt > 0 {
                    Some(round_n(dm.soft_sum / dm.soft_cnt as f64, 1))
                } else {
                    None
                },
                low_hit_cnt: dm.low_hit_cnt,
                hard_fault_cnt: dm.hard_fault_cnt,
                avg_used_gb: round_n(dm.used_sum / denom_u as f64, 2),
                max_used_gb: round_n(dm.used_max, 2),
                avg_commit_pct: round_n(dm.commit_sum / denom_u as f64, 1),
                min_standby_gb: if dm.sb_min_real < 9000.0 {
                    Some(round_n(dm.sb_min_real, 2))
                } else if dm.sb_min < 9000.0 {
                    Some(round_n(dm.sb_min, 2))
                } else {
                    None
                },
                max_pages_in_sec: round_n(dm.max_pin, 1),
                core_boot_gb: dm.boot_core,
            }
        })
        .collect();

    // Boot baseline
    let mut sorted_boots = raw_boot;
    sorted_boots.sort_by(|a, b| {
        val_str(a, "bootTimeUtc")
            .unwrap_or_default()
            .cmp(&val_str(b, "bootTimeUtc").unwrap_or_default())
    });
    let boot_skip = sorted_boots.len().saturating_sub(10);
    let boot_baseline: Vec<McBootBaseline> = sorted_boots
        .into_iter()
        .skip(boot_skip)
        .map(|b| {
            let core_top = b
                .get("coreTopFamilies")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .take(3)
                        .map(|f| {
                            format!(
                                "{}:{}M",
                                val_str(f, "family").unwrap_or_default(),
                                val_f64(f, "privMb").unwrap_or(0.0).round() as i64
                            )
                        })
                        .collect::<Vec<_>>()
                        .join(",")
                })
                .unwrap_or_default();
            McBootBaseline {
                boot_time_utc: val_str(&b, "bootTimeUtc").unwrap_or_default(),
                core_boot_priv_gb: val_f64(&b, "coreBootPrivGb").unwrap_or(0.0),
                early_app_priv_gb: val_f64(&b, "earlyAppPrivGb").unwrap_or(0.0),
                used_gb: val_f64(&b, "usedGb").unwrap_or(0.0),
                compressed_mb: val_f64(&b, "compressedMb").unwrap_or(0.0),
                pagefile_peak_mb: val_f64(&b, "pagefilePeakMb").unwrap_or(0.0) as i64,
                sys_main_state: val_str(&b, "sysMainState").unwrap_or_default(),
                hiberboot_enabled: crate::charts::val_i64(&b, "hiberbootEnabled"),
                core_top,
                peak_used_gb: val_f64(&b, "peakUsedGb"),
                peak_commit_pct: val_f64(&b, "peakCommitPct"),
                peak_boot_cpu_pct: val_f64(&b, "peakBootCpuPct"),
                startup_offenders: crate::charts::val_str_arr(&b, "startupOffenders"),
            }
        })
        .collect();

    SeriesOutput {
        top_drivers,
        hourly_series,
        daily_series,
        boot_baseline,
    }
}
