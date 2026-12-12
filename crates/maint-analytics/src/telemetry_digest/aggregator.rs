use super::types::{
    CurvePoint, CurveSummaryStats, CurveThreshold, DigestAiDomain, DigestArtifactRefs,
    DigestAuditDomain, DigestCategorySummary, DigestDiskDomain, DigestDomains, DigestInsightItem,
    DigestKpis, DigestMemCacheDomain, DigestVolumeForecast, DigestWindowQuery,
    MaintTelemetryDigestV1, QuantitativeCurve,
};
use super::window::{resolve_digest_window, ComputedWindowBounds};
use crate::gc::analytics::get_maint_gc_analytics;
use crate::gc::ledger_io::{gc_drive_key, gc_ledger_path, read_maint_gc_ledger};
use crate::memcache::trend_io::read_trend_pts_windowed;
use crate::memcache::types::McThresholds;
use maint_core::config::Policy;
use maint_core::error::Result;
use maint_core::logging::parse_utc_datetime as parse_utc_flex;
use maint_core::math::{quantile, round_n};
use maint_core::store::RollingStore;
use maint_core::sync::read_json_no_bom;
use maint_core::{now_iso_utc, OutPaths, UtcTimestamp};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

fn short_bucket_label(bucket_key: &str, bucket_kind: &str) -> String {
    if bucket_kind == "hour" {
        bucket_key
            .get(5..16)
            .unwrap_or(bucket_key)
            .replace('T', " ")
    } else {
        bucket_key.get(5..10).unwrap_or(bucket_key).to_owned()
    }
}

fn delta_pct(cur: f64, prev: f64) -> Option<f64> {
    if prev.abs() < 1e-6 {
        None
    } else {
        Some(round_n((cur - prev) / prev.abs() * 100.0, 1))
    }
}

fn summarize_series(
    points: &[CurvePoint],
    total_mode: bool,
    prev_total: Option<f64>,
    prev_mean: Option<f64>,
) -> CurveSummaryStats {
    let mut cnt = 0usize;
    let mut sum = 0.0_f64;
    let mut min_v = f64::INFINITY;
    let mut max_v = f64::NEG_INFINITY;
    let mut latest = None;
    for p in points {
        if let Some(v) = p.value {
            cnt += 1;
            sum += v;
            min_v = min_v.min(v);
            max_v = max_v.max(v);
            latest = Some(v);
        }
    }
    if cnt == 0 {
        return CurveSummaryStats {
            prev_total,
            prev_mean,
            ..Default::default()
        };
    }
    let mean = round_n(sum / cnt as f64, 2);
    let min_r = round_n(min_v, 2);
    let max_r = round_n(max_v, 2);
    let latest_r = latest.map(|v| round_n(v, 2));
    let tot = total_mode.then(|| round_n(sum, 2));
    let delta = if total_mode {
        prev_total.and_then(|pt| delta_pct(sum, pt))
    } else {
        prev_mean.and_then(|pm| delta_pct(mean, pm))
    };
    CurveSummaryStats {
        min: Some(min_r),
        max: Some(max_r),
        mean: Some(mean),
        latest: latest_r,
        total: tot,
        prev_total: prev_total.map(|v| round_n(v, 2)),
        prev_mean: prev_mean.map(|v| round_n(v, 2)),
        delta_pct_vs_prev: delta,
    }
}

#[derive(Default, Clone, Copy)]
struct DiskBucketAcc {
    disk_mb: f64,
    dev_mb: f64,
    lzx_mb: f64,
    non_empty: bool,
}

#[derive(Default)]
struct McBucketsSoA {
    samples: Vec<usize>,
    used_sum: Vec<f64>,
    used_max: Vec<f64>,
    commit_sum: Vec<f64>,
    standby_min: Vec<Option<f64>>,
    copy_sum: Vec<f64>,
    copy_cnt: Vec<u32>,
    soft_sum: Vec<f64>,
    soft_cnt: Vec<u32>,
}

impl McBucketsSoA {
    fn with_len(n: usize) -> Self {
        Self {
            samples: vec![0; n],
            used_sum: vec![0.0; n],
            used_max: vec![0.0; n],
            commit_sum: vec![0.0; n],
            standby_min: vec![None; n],
            copy_sum: vec![0.0; n],
            copy_cnt: vec![0; n],
            soft_sum: vec![0.0; n],
            soft_cnt: vec![0; n],
        }
    }
}

#[derive(Default, Clone, Copy)]
struct AuditBucketAcc {
    runs: usize,
    healthy: usize,
    pass_ratio_sum: f64,
    system_free_end: Option<f64>,
    dev_free_end: Option<f64>,
}

/// O(1) arithmetic timestamp-to-bucket index eliminating per-sample `String` allocation and `HashMap` lookup.
struct DenseBucketIndex {
    tz_secs: i64,
    step_secs: i64,
    first_unit: i64,
    len: usize,
}

impl DenseBucketIndex {
    fn from_window(win: &ComputedWindowBounds) -> Self {
        let step_secs = if win.bucket_kind == "hour" {
            3600
        } else {
            86_400
        };
        let tz_secs = i64::from(win.tz_offset_minutes) * 60;
        let first_unit = (win.from_utc.timestamp() + tz_secs).div_euclid(step_secs);
        Self {
            tz_secs,
            step_secs,
            first_unit,
            len: win.resolved.bucket_keys.len(),
        }
    }

    #[inline]
    fn index_of(&self, dt: UtcTimestamp) -> Option<usize> {
        let unit = (dt.timestamp() + self.tz_secs).div_euclid(self.step_secs);
        let rel = unit - self.first_unit;
        if rel < 0 {
            return None;
        }
        let idx = rel as usize;
        (idx < self.len).then_some(idx)
    }
}

/// Aggregate disk GC, memory/cache, audit constraints, and AI sessions/token ledger across an arbitrary `[from, to]` window.
pub fn compute_telemetry_digest(
    out_dir: &Path,
    main_dir: &Path,
    query: &DigestWindowQuery,
    now_override: Option<UtcTimestamp>,
) -> Result<MaintTelemetryDigestV1> {
    let pol = maint_core::global_policy_pool()
        .snapshot_for(main_dir)
        .map(|s| s.policy)
        .unwrap_or_else(|_| std::sync::Arc::new(Policy::default()));
    let obs = maint_core::cached_logging_policy(main_dir);
    let now_utc = now_override.unwrap_or_else(UtcTimestamp::now);
    let win = resolve_digest_window(query, &obs.telemetry_digest, now_utc)?;
    let paths = OutPaths::new(out_dir);

    let (disk_gc, mut disk_curves, mem_gc_gb) = aggregate_disk_and_gc(
        out_dir,
        main_dir,
        &pol,
        obs.telemetry_digest.compare_previous_period,
        &win,
    )?;
    let (memory_cache, mem_curves) = aggregate_memory_and_cache(
        out_dir,
        &pol,
        obs.telemetry_digest.compare_previous_period,
        &win,
    );
    let (audit_health, audit_curves) =
        aggregate_audit_history(out_dir, &pol, &win, &mut disk_curves);
    let (ai_sessions, ai_curves) =
        aggregate_ai_domain(out_dir, &win, obs.telemetry_digest.compare_previous_period);

    let mut curves = Vec::new();
    curves.extend(disk_curves);
    curves.extend(mem_curves);
    curves.extend(audit_curves);
    curves.extend(ai_curves);

    let kpis = DigestKpis {
        disk_reclaimed_gb: disk_gc.reclaimed_gb,
        disk_delta_pct: disk_gc.delta_pct,
        lzx_saved_gb: disk_gc.lzx_saved_gb,
        mem_vram_reclaimed_gb: mem_gc_gb,
        avg_copy_hit_pct: memory_cache.avg_copy_hit_pct,
        audit_healthy_pct: audit_health.healthy_rate_pct,
        ai_requests: ai_sessions.requests,
        ai_cache_hit_pct: ai_sessions.cache_hit_pct,
        ai_cost_usd: ai_sessions.cost_usd,
        ai_cost_delta_pct: ai_sessions.cost_delta_pct,
    };

    let insights = synthesize_insights(&disk_gc, &memory_cache, &audit_health, &ai_sessions);

    Ok(MaintTelemetryDigestV1 {
        schema_version: "1.0".to_owned(),
        generated_at_utc: now_iso_utc(),
        window: win.resolved,
        kpis,
        domains: DigestDomains {
            disk_gc,
            memory_cache,
            audit_health,
            ai_sessions,
        },
        curves,
        insights,
        artifacts: DigestArtifactRefs {
            json: paths.telemetry_digest_latest_json().display().to_string(),
            markdown: paths.telemetry_digest_latest_md().display().to_string(),
            openmetrics: paths.telemetry_openmetrics_prom().display().to_string(),
            otlp_json: paths.telemetry_otlp_latest_json().display().to_string(),
            history_jsonl: paths.telemetry_digest_history_jsonl().display().to_string(),
        },
    })
}

fn aggregate_disk_and_gc(
    out_dir: &Path,
    main_dir: &Path,
    pol: &Policy,
    compare_prev: bool,
    win: &ComputedWindowBounds,
) -> Result<(DigestDiskDomain, Vec<QuantitativeCurve>, f64)> {
    let ledger_exists = gc_ledger_path(out_dir).is_file();
    let ledger_rows = if ledger_exists {
        read_maint_gc_ledger(out_dir)
    } else {
        Vec::new()
    };
    let gc_baseline = if ledger_exists {
        get_maint_gc_analytics(out_dir, main_dir, false, 10).ok()
    } else {
        None
    };

    let dev_idx: Option<usize> = pol
        .resolved_dev_drive_prefix()
        .and_then(|s| s.trim_end_matches(':').as_bytes().first().copied())
        .filter(|b| b.is_ascii_alphabetic())
        .map(|b| (b.to_ascii_uppercase() - b'A') as usize);

    let bucket_index = DenseBucketIndex::from_window(win);
    let mut cur_buckets = vec![DiskBucketAcc::default(); win.resolved.bucket_keys.len()];
    let mut prev_by_idx = vec![0.0_f64; win.resolved.bucket_keys.len()];
    let mut prev_has_val = vec![false; win.resolved.bucket_keys.len()];
    let mut runs = 0usize;
    let mut tot_disk_mb = 0.0_f64;
    let mut drive_mb_arr = [0.0_f64; 26];
    let mut extra_volumes_mb: BTreeMap<String, f64> = BTreeMap::new();
    let mut tot_lzx_mb = 0.0_f64;
    let mut tot_mem_vram_mb = 0.0_f64;
    let mut prev_disk_mb = 0.0_f64;

    struct CatAcc {
        mb: f64,
        count: usize,
        max_mb: f64,
        last_ts: String,
    }
    let mut cats: BTreeMap<String, CatAcc> = BTreeMap::new();
    let prev_span_secs = (win.prev_to_utc - win.prev_from_utc).num_seconds().max(1) as f64;
    let n_buckets = win.resolved.bucket_keys.len().max(1);

    for ev in &ledger_rows {
        let Some(dt) = parse_utc_flex(&ev.ts) else {
            continue;
        };
        if compare_prev
            && dt >= win.prev_from_utc
            && dt < win.prev_to_utc
            && ev.disk_reclaimed_mb > 0.0
        {
            prev_disk_mb += ev.disk_reclaimed_mb;
            let frac = ((dt - win.prev_from_utc).num_seconds().max(0) as f64) / prev_span_secs;
            let idx = ((frac * n_buckets as f64).floor() as usize).min(n_buckets - 1);
            if idx < prev_by_idx.len() {
                prev_by_idx[idx] += ev.disk_reclaimed_mb;
                prev_has_val[idx] = true;
            }
            continue;
        }
        if dt < win.from_utc || dt > win.to_utc {
            continue;
        }
        let Some(b_idx) = bucket_index.index_of(dt) else {
            continue;
        };
        let acc = &mut cur_buckets[b_idx];
        acc.non_empty = true;
        if ev.mem_reclaimed_mb > 0.0 || ev.vram_reclaimed_mb > 0.0 {
            tot_mem_vram_mb += ev.mem_reclaimed_mb + ev.vram_reclaimed_mb;
        }
        if ev.disk_reclaimed_mb > 0.0 {
            runs += 1;
            tot_disk_mb += ev.disk_reclaimed_mb;
            acc.disk_mb += ev.disk_reclaimed_mb;
        }
        if let Some(drv_map_fn) = ev.system_free_after_gb.or(ev.system_free_before_gb) {
            let _ = drv_map_fn;
        }

        for (drv_raw, &mb) in &ev.by_drive_mb {
            let trimmed = drv_raw.trim();
            if trimmed.eq_ignore_ascii_case("LZX") {
                tot_lzx_mb += mb;
                acc.lzx_mb += mb;
            } else {
                let b = trimmed.as_bytes();
                let single_idx = if b.first().is_some_and(u8::is_ascii_alphabetic)
                    && (b.len() == 1 || b.get(1) == Some(&b':'))
                {
                    Some((b[0].to_ascii_uppercase() - b'A') as usize)
                } else {
                    None
                };
                if let Some(d_i) = single_idx {
                    drive_mb_arr[d_i] += mb;
                    if dev_idx == Some(d_i) {
                        acc.dev_mb += mb;
                    }
                } else {
                    let dk = gc_drive_key(trimmed, trimmed);
                    if dk == "LZX" {
                        tot_lzx_mb += mb;
                        acc.lzx_mb += mb;
                    } else {
                        *extra_volumes_mb.entry(dk).or_insert(0.0) += mb;
                    }
                }
            }
        }
        for (cat, &mb) in &ev.by_category_mb {
            let entry = cats.entry(cat.clone()).or_insert(CatAcc {
                mb: 0.0,
                count: 0,
                max_mb: 0.0,
                last_ts: String::new(),
            });
            entry.mb += mb;
            entry.count += 1;
            if mb > entry.max_mb {
                entry.max_mb = mb;
            }
            if ev.ts > entry.last_ts {
                entry.last_ts = ev.ts.clone();
            }
        }
    }

    let mut top_categories: Vec<DigestCategorySummary> = cats
        .into_iter()
        .map(|(cat, a)| DigestCategorySummary {
            category: cat,
            mb: round_n(a.mb, 1),
            gb: round_n(a.mb / 1024.0, 2),
            share_pct: if tot_disk_mb > 0.0 {
                round_n(a.mb * 100.0 / tot_disk_mb, 1)
            } else {
                0.0
            },
            count: a.count,
            max_mb: round_n(a.max_mb, 1),
            last_ts: a.last_ts,
        })
        .collect();
    top_categories.sort_by(|a, b| b.mb.total_cmp(&a.mb));
    top_categories.truncate(10);

    let mut daily_pts = Vec::with_capacity(win.resolved.bucket_keys.len());
    let mut cum_pts = Vec::with_capacity(win.resolved.bucket_keys.len());
    let mut lzx_pts = Vec::with_capacity(win.resolved.bucket_keys.len());
    let mut running_gb = 0.0_f64;

    for (i, bk) in win.resolved.bucket_keys.iter().enumerate() {
        let lbl = short_bucket_label(bk, &win.bucket_kind);
        let acc = cur_buckets[i];
        let gb = round_n(if acc.non_empty { acc.disk_mb } else { 0.0 } / 1024.0, 2);
        let lzx_gb = round_n(if acc.non_empty { acc.lzx_mb } else { 0.0 } / 1024.0, 3);
        let prev_gb = prev_has_val[i].then(|| round_n(prev_by_idx[i] / 1024.0, 2));
        running_gb = round_n(running_gb + gb, 2);
        daily_pts.push(CurvePoint {
            bucket: bk.clone(),
            label: lbl.clone(),
            value: Some(gb),
            prev_value: prev_gb,
            secondary: acc.non_empty.then(|| round_n(acc.dev_mb / 1024.0, 2)),
            min: None,
            max: None,
        });
        cum_pts.push(CurvePoint {
            bucket: bk.clone(),
            label: lbl.clone(),
            value: Some(running_gb),
            prev_value: None,
            secondary: None,
            min: None,
            max: None,
        });
        lzx_pts.push(CurvePoint {
            bucket: bk.clone(),
            label: lbl,
            value: Some(lzx_gb),
            prev_value: None,
            secondary: None,
            min: None,
            max: None,
        });
    }

    let reclaimed_gb = round_n(tot_disk_mb / 1024.0, 2);
    let reclaimed_prev_gb = if compare_prev {
        round_n(prev_disk_mb / 1024.0, 2)
    } else {
        0.0
    };
    let delta = compare_prev
        .then(|| delta_pct(reclaimed_gb, reclaimed_prev_gb))
        .flatten();
    let days_span = (win.resolved.duration_hours / 24.0).max(0.25);

    let mut by_volume_gb: BTreeMap<String, f64> = BTreeMap::new();
    for (idx, &mb) in drive_mb_arr.iter().enumerate() {
        if mb != 0.0 {
            let ch = (b'A' + idx as u8) as char;
            by_volume_gb.insert(ch.to_string(), round_n(mb / 1024.0, 2));
        }
    }
    for (k, mb) in extra_volumes_mb {
        by_volume_gb.insert(k, round_n(mb / 1024.0, 2));
    }

    let disk_domain = DigestDiskDomain {
        runs,
        reclaimed_gb,
        reclaimed_prev_gb,
        delta_pct: delta,
        by_volume_gb,
        lzx_saved_gb: round_n(tot_lzx_mb / 1024.0, 2),
        avg_daily_gb: round_n(reclaimed_gb / days_span, 2),
        pending_safe_gb: gc_baseline.as_ref().and_then(|g| g.summary.pending_safe_gb),
        volume_forecasts: gc_baseline
            .map(|g| {
                g.summary
                    .volume_forecasts
                    .into_iter()
                    .map(|v| DigestVolumeForecast {
                        drive: v.drive,
                        role: v.role.to_owned(),
                        free_gb: v.free_gb,
                        yellow_gb: v.yellow_gb,
                        red_gb: v.red_gb,
                        burn_gb_per_day: v.burn_gb_per_day,
                        days_to_yellow: v.days_to_yellow,
                        watermark: v.watermark.to_owned(),
                    })
                    .collect()
            })
            .unwrap_or_default(),
        top_categories,
    };

    let daily_stats = summarize_series(
        &daily_pts,
        true,
        compare_prev.then_some(reclaimed_prev_gb),
        None,
    );
    let cum_stats = summarize_series(&cum_pts, false, None, None);
    let lzx_stats = summarize_series(&lzx_pts, true, None, None);

    let curves = vec![
        QuantitativeCurve {
            id: "disk_reclaimed_gb".to_owned(),
            title: "Disk GC Reclaimed per Bucket".to_owned(),
            domain: "disk_gc".to_owned(),
            metric_kind: "rate".to_owned(),
            aggregation: "sum".to_owned(),
            unit: "GB".to_owned(),
            secondary_unit: Some("DevGB".to_owned()),
            thresholds: Vec::new(),
            points: daily_pts,
            stats: daily_stats,
        },
        QuantitativeCurve {
            id: "disk_cumulative_gb".to_owned(),
            title: "Cumulative Disk GC Reclaimed".to_owned(),
            domain: "disk_gc".to_owned(),
            metric_kind: "cumulative".to_owned(),
            aggregation: "last".to_owned(),
            unit: "GB".to_owned(),
            secondary_unit: None,
            thresholds: Vec::new(),
            points: cum_pts,
            stats: cum_stats,
        },
        QuantitativeCurve {
            id: "lzx_saved_gb".to_owned(),
            title: "Lossless NTFS LZX Space Saved".to_owned(),
            domain: "disk_gc".to_owned(),
            metric_kind: "rate".to_owned(),
            aggregation: "sum".to_owned(),
            unit: "GB".to_owned(),
            secondary_unit: None,
            thresholds: Vec::new(),
            points: lzx_pts,
            stats: lzx_stats,
        },
    ];

    Ok((disk_domain, curves, round_n(tot_mem_vram_mb / 1024.0, 2)))
}

fn aggregate_memory_and_cache(
    out_dir: &Path,
    pol: &Policy,
    compare_prev: bool,
    win: &ComputedWindowBounds,
) -> (DigestMemCacheDomain, Vec<QuantitativeCurve>) {
    let trend_path = OutPaths::new(out_dir).runtime_trend();
    let cfg = McThresholds::from_policy(pol);
    let cutoff = if compare_prev {
        win.prev_from_utc
    } else {
        win.from_utc
    };
    let pts = read_trend_pts_windowed(&trend_path, &cfg, Some(cutoff));

    let bucket_index = DenseBucketIndex::from_window(win);
    let mut cur_buckets = McBucketsSoA::with_len(win.resolved.bucket_keys.len());
    let (mut prev_copy_sum, mut prev_copy_cnt) = (0.0_f64, 0usize);
    let (mut prev_used_sum, mut prev_used_cnt) = (0.0_f64, 0usize);
    let (mut cur_used_sum, mut cur_used_cnt) = (0.0_f64, 0usize);
    let (mut cur_commit_sum, mut cur_commit_cnt) = (0.0_f64, 0usize);
    let mut cur_copy_hits = Vec::new();
    let (mut cur_soft_sum, mut cur_soft_cnt) = (0.0_f64, 0usize);
    let mut min_sb = f64::INFINITY;
    let mut max_used = 0.0_f64;
    let mut max_pin = 0.0_f64;
    let mut total_samples = 0usize;

    for p in &pts {
        if compare_prev && p.dt >= win.prev_from_utc && p.dt < win.prev_to_utc {
            prev_used_sum += p.used_gb;
            prev_used_cnt += 1;
            if p.likely_active_copy {
                if let Some(ch) = p.copy_hit_pct {
                    prev_copy_sum += ch;
                    prev_copy_cnt += 1;
                }
            }
            continue;
        }
        if p.dt < win.from_utc || p.dt > win.to_utc {
            continue;
        }
        total_samples += 1;
        cur_used_sum += p.used_gb;
        cur_used_cnt += 1;
        cur_commit_sum += p.commit_pct;
        cur_commit_cnt += 1;
        max_used = max_used.max(p.used_gb);
        max_pin = max_pin.max(p.pages_in_sec);
        if let Some(sb) = p.standby_gb {
            min_sb = min_sb.min(sb);
        }
        if p.likely_active_copy {
            if let Some(ch) = p.copy_hit_pct {
                cur_copy_hits.push(ch);
            }
        }
        if let Some(sh) = p.soft_hit_pct {
            cur_soft_sum += sh;
            cur_soft_cnt += 1;
        }

        if let Some(bi) = bucket_index.index_of(p.dt) {
            cur_buckets.samples[bi] += 1;
            cur_buckets.used_sum[bi] += p.used_gb;
            cur_buckets.used_max[bi] = cur_buckets.used_max[bi].max(p.used_gb);
            cur_buckets.commit_sum[bi] += p.commit_pct;
            if let Some(sb) = p.standby_gb {
                cur_buckets.standby_min[bi] =
                    Some(cur_buckets.standby_min[bi].map_or(sb, |m| m.min(sb)));
            }
            if p.likely_active_copy {
                if let Some(ch) = p.copy_hit_pct {
                    cur_buckets.copy_sum[bi] += ch;
                    cur_buckets.copy_cnt[bi] += 1;
                }
            }
            if let Some(sh) = p.soft_hit_pct {
                cur_buckets.soft_sum[bi] += sh;
                cur_buckets.soft_cnt[bi] += 1;
            }
        }
    }

    #[derive(Deserialize, Serialize)]
    struct SpikeTsRow {
        #[serde(default)]
        ts: String,
    }
    let spikes_p = OutPaths::new(out_dir).resource_spikes();
    let spike_events = RollingStore::<SpikeTsRow>::new(&spikes_p, 0)
        .read_tail_until(10_000, |r| {
            parse_utc_flex(&r.ts).is_some_and(|dt| dt < win.from_utc)
        })
        .into_iter()
        .filter(|r| parse_utc_flex(&r.ts).is_some_and(|dt| dt >= win.from_utc && dt <= win.to_utc))
        .count();

    let mut used_pts = Vec::with_capacity(win.resolved.bucket_keys.len());
    let mut sb_pts = Vec::with_capacity(win.resolved.bucket_keys.len());
    let mut hit_pts = Vec::with_capacity(win.resolved.bucket_keys.len());
    for (i, bk) in win.resolved.bucket_keys.iter().enumerate() {
        let lbl = short_bucket_label(bk, &win.bucket_kind);
        let samples = cur_buckets.samples[i];
        used_pts.push(CurvePoint {
            bucket: bk.clone(),
            label: lbl.clone(),
            value: (samples > 0).then(|| round_n(cur_buckets.used_sum[i] / samples as f64, 2)),
            prev_value: None,
            secondary: (samples > 0)
                .then(|| round_n(cur_buckets.commit_sum[i] / samples as f64, 1)),
            min: None,
            max: (samples > 0).then(|| round_n(cur_buckets.used_max[i], 2)),
        });
        sb_pts.push(CurvePoint {
            bucket: bk.clone(),
            label: lbl.clone(),
            value: cur_buckets.standby_min[i].map(|v| round_n(v, 2)),
            prev_value: None,
            secondary: None,
            min: None,
            max: None,
        });
        let cc = cur_buckets.copy_cnt[i];
        let avg_c = (cc > 0).then(|| round_n(cur_buckets.copy_sum[i] / f64::from(cc), 1));
        let sc = cur_buckets.soft_cnt[i];
        let avg_s = (sc > 0).then(|| round_n(cur_buckets.soft_sum[i] / f64::from(sc), 1));
        hit_pts.push(CurvePoint {
            bucket: bk.clone(),
            label: lbl,
            value: avg_c,
            prev_value: None,
            secondary: avg_s,
            min: None,
            max: None,
        });
    }

    let prev_copy_mean =
        (prev_copy_cnt > 0).then(|| round_n(prev_copy_sum / prev_copy_cnt as f64, 1));
    let prev_used_mean =
        (prev_used_cnt > 0).then(|| round_n(prev_used_sum / prev_used_cnt as f64, 2));
    let avg_copy_hit_pct = (!cur_copy_hits.is_empty()).then(|| {
        round_n(
            cur_copy_hits.iter().sum::<f64>() / cur_copy_hits.len() as f64,
            1,
        )
    });

    let domain = DigestMemCacheDomain {
        samples: total_samples,
        active_copy_samples: cur_copy_hits.len(),
        avg_used_ram_gb: (cur_used_cnt > 0).then(|| round_n(cur_used_sum / cur_used_cnt as f64, 2)),
        max_used_ram_gb: (cur_used_cnt > 0).then(|| round_n(max_used, 2)),
        avg_commit_pct: (cur_commit_cnt > 0)
            .then(|| round_n(cur_commit_sum / cur_commit_cnt as f64, 1)),
        min_standby_gb: min_sb.is_finite().then(|| round_n(min_sb, 2)),
        avg_copy_hit_pct,
        p10_copy_hit_pct: quantile(&cur_copy_hits, 0.10).map(|v| round_n(v, 1)),
        avg_soft_hit_pct: (cur_soft_cnt > 0)
            .then(|| round_n(cur_soft_sum / cur_soft_cnt as f64, 1)),
        max_pages_in_sec: round_n(max_pin, 1),
        spike_events,
        mem_vram_reclaimed_gb: 0.0,
    };

    let used_stats = summarize_series(&used_pts, false, None, prev_used_mean);
    let sb_stats = summarize_series(&sb_pts, false, None, None);
    let hit_stats = summarize_series(&hit_pts, false, None, prev_copy_mean);

    let curves = vec![
        QuantitativeCurve {
            id: "mem_used_ram_gb".to_owned(),
            title: "RAM Used Avg / Peak & Commit%".to_owned(),
            domain: "memory_cache".to_owned(),
            metric_kind: "gauge".to_owned(),
            aggregation: "mean".to_owned(),
            unit: "GB".to_owned(),
            secondary_unit: Some("Commit%".to_owned()),
            thresholds: Vec::new(),
            points: used_pts,
            stats: used_stats,
        },
        QuantitativeCurve {
            id: "mem_standby_min_gb".to_owned(),
            title: "Minimum Standby Page Cache Pool".to_owned(),
            domain: "memory_cache".to_owned(),
            metric_kind: "gauge".to_owned(),
            aggregation: "min".to_owned(),
            unit: "GB".to_owned(),
            secondary_unit: None,
            thresholds: vec![CurveThreshold {
                label: format!("SQUEEZE_{:.0}G", cfg.sb_warn_gb),
                value: cfg.sb_warn_gb,
                severity: "red".to_owned(),
            }],
            points: sb_pts,
            stats: sb_stats,
        },
        QuantitativeCurve {
            id: "file_cache_hit_pct".to_owned(),
            title: "Active File-Cache CopyRead Hit%".to_owned(),
            domain: "memory_cache".to_owned(),
            metric_kind: "ratio".to_owned(),
            aggregation: "mean".to_owned(),
            unit: "%".to_owned(),
            secondary_unit: Some("SoftHit%".to_owned()),
            thresholds: vec![CurveThreshold {
                label: format!("WARN_{:.0}%", cfg.copy_warn_pct),
                value: cfg.copy_warn_pct,
                severity: "yellow".to_owned(),
            }],
            points: hit_pts,
            stats: hit_stats,
        },
    ];

    (domain, curves)
}

fn aggregate_audit_history(
    out_dir: &Path,
    policy: &Policy,
    win: &ComputedWindowBounds,
    disk_curves: &mut Vec<QuantitativeCurve>,
) -> (DigestAuditDomain, Vec<QuantitativeCurve>) {
    #[derive(Deserialize, Serialize)]
    #[serde(rename_all = "camelCase")]
    struct AuditHistRow {
        #[serde(default)]
        ts: String,
        #[serde(default)]
        verdict: String,
        #[serde(default)]
        con_pass: Option<f64>,
        #[serde(default)]
        con_tot: Option<f64>,
        #[serde(default)]
        system_free_gb: Option<f64>,
        #[serde(default)]
        dev_free_gb: Option<f64>,
    }
    let hist_p = OutPaths::new(out_dir).history_metrics();
    let rows = RollingStore::<AuditHistRow>::new(&hist_p, 0).read_tail_until(10_000, |r| {
        parse_utc_flex(&r.ts).is_some_and(|dt| dt < win.from_utc)
    });
    let bucket_index = DenseBucketIndex::from_window(win);
    let mut cur_buckets = vec![AuditBucketAcc::default(); win.resolved.bucket_keys.len()];
    let mut total_runs = 0usize;
    let mut healthy_runs = 0usize;
    let mut pass_ratio_sum = 0.0_f64;
    let mut verdicts: BTreeMap<String, usize> = BTreeMap::new();
    let mut latest_verdict: Option<String> = None;

    for r in &rows {
        let Some(dt) = parse_utc_flex(&r.ts) else {
            continue;
        };
        if dt < win.from_utc || dt > win.to_utc {
            continue;
        }
        total_runs += 1;
        let v_slice = if r.verdict.is_empty() {
            "UNKNOWN"
        } else {
            r.verdict.as_str()
        };
        if let Some(cnt) = verdicts.get_mut(v_slice) {
            *cnt += 1;
        } else {
            verdicts.insert(v_slice.to_owned(), 1);
        }
        let is_h = v_slice.eq_ignore_ascii_case("HEALTHY");
        if is_h {
            healthy_runs += 1;
        }
        latest_verdict = Some(v_slice.to_owned());

        let pass = r.con_pass.unwrap_or(0.0);
        let tot = r.con_tot.unwrap_or(0.0);
        let ratio = if tot > 0.0 { pass * 100.0 / tot } else { 100.0 };
        pass_ratio_sum += ratio;

        if let Some(bi) = bucket_index.index_of(dt) {
            let acc = &mut cur_buckets[bi];
            acc.runs += 1;
            if is_h {
                acc.healthy += 1;
            }
            acc.pass_ratio_sum += ratio;
            if let Some(cf) = r.system_free_gb.filter(|&x| x > 0.0) {
                acc.system_free_end = Some(cf);
            }
            if let Some(rf) = r.dev_free_gb.filter(|&x| x > 0.0) {
                acc.dev_free_end = Some(rf);
            }
        }
    }

    let mut pass_pts = Vec::with_capacity(win.resolved.bucket_keys.len());
    let mut sys_free_pts = Vec::with_capacity(win.resolved.bucket_keys.len());
    let mut dev_free_pts = Vec::with_capacity(win.resolved.bucket_keys.len());
    for (i, bk) in win.resolved.bucket_keys.iter().enumerate() {
        let lbl = short_bucket_label(bk, &win.bucket_kind);
        let acc = cur_buckets[i];
        pass_pts.push(CurvePoint {
            bucket: bk.clone(),
            label: lbl.clone(),
            value: (acc.runs > 0).then(|| round_n(acc.pass_ratio_sum / acc.runs as f64, 1)),
            prev_value: None,
            secondary: (acc.runs > 0).then_some(acc.runs as f64),
            min: None,
            max: None,
        });
        sys_free_pts.push(CurvePoint {
            bucket: bk.clone(),
            label: lbl.clone(),
            value: acc.system_free_end.map(|v| round_n(v, 2)),
            prev_value: None,
            secondary: None,
            min: None,
            max: None,
        });
        dev_free_pts.push(CurvePoint {
            bucket: bk.clone(),
            label: lbl,
            value: acc.dev_free_end.map(|v| round_n(v, 2)),
            prev_value: None,
            secondary: None,
            min: None,
            max: None,
        });
    }

    if sys_free_pts.iter().any(|p| p.value.is_some()) {
        let stats = summarize_series(&sys_free_pts, false, None, None);
        let m1_healthy = policy.thresholds.resolved_m1_healthy_gb();
        disk_curves.push(QuantitativeCurve {
            id: "volume_headroom_system_gb".to_owned(),
            title: "System Drive Free Headroom".to_owned(),
            domain: "disk_gc".to_owned(),
            metric_kind: "gauge".to_owned(),
            aggregation: "last".to_owned(),
            unit: "GB".to_owned(),
            secondary_unit: None,
            thresholds: vec![CurveThreshold {
                label: format!("HEALTHY_{m1_healthy:.0}G"),
                value: m1_healthy,
                severity: "green".to_owned(),
            }],
            points: sys_free_pts,
            stats,
        });
    }
    if dev_free_pts.iter().any(|p| p.value.is_some()) {
        let stats = summarize_series(&dev_free_pts, false, None, None);
        let yellow_gb = policy.autogc.resolved_watermark_yellow_gb();
        disk_curves.push(QuantitativeCurve {
            id: "volume_headroom_dev_gb".to_owned(),
            title: "Dev Drive Free Headroom".to_owned(),
            domain: "disk_gc".to_owned(),
            metric_kind: "gauge".to_owned(),
            aggregation: "last".to_owned(),
            unit: "GB".to_owned(),
            secondary_unit: None,
            thresholds: vec![CurveThreshold {
                label: format!("YELLOW_{yellow_gb:.0}G"),
                value: yellow_gb,
                severity: "yellow".to_owned(),
            }],
            points: dev_free_pts,
            stats,
        });
    }

    let pass_stats = summarize_series(&pass_pts, false, None, None);
    let audit_domain = DigestAuditDomain {
        runs: total_runs,
        healthy_runs,
        healthy_rate_pct: (total_runs > 0)
            .then(|| round_n(healthy_runs as f64 * 100.0 / total_runs as f64, 1)),
        avg_pass_ratio_pct: (total_runs > 0)
            .then(|| round_n(pass_ratio_sum / total_runs as f64, 1)),
        latest_verdict,
        verdict_breakdown: verdicts,
    };

    let curves = vec![QuantitativeCurve {
        id: "audit_pass_ratio_pct".to_owned(),
        title: "Governance Constraint Pass Rate%".to_owned(),
        domain: "audit_health".to_owned(),
        metric_kind: "ratio".to_owned(),
        aggregation: "mean".to_owned(),
        unit: "%".to_owned(),
        secondary_unit: Some("Runs".to_owned()),
        thresholds: vec![CurveThreshold {
            label: "TARGET_100%".to_owned(),
            value: 100.0,
            severity: "green".to_owned(),
        }],
        points: pass_pts,
        stats: pass_stats,
    }];

    (audit_domain, curves)
}

#[cfg(not(feature = "sqlite-sessions"))]
fn aggregate_ai_domain(
    out_dir: &Path,
    win: &ComputedWindowBounds,
    _compare_prev: bool,
) -> (DigestAiDomain, Vec<QuantitativeCurve>) {
    aggregate_ai_domain_impl(out_dir, win, false)
}

#[cfg(feature = "sqlite-sessions")]
fn aggregate_ai_domain(
    out_dir: &Path,
    win: &ComputedWindowBounds,
    compare_prev: bool,
) -> (DigestAiDomain, Vec<QuantitativeCurve>) {
    aggregate_ai_domain_impl(out_dir, win, compare_prev)
}

fn aggregate_ai_domain_impl(
    out_dir: &Path,
    win: &ComputedWindowBounds,
    compare_prev: bool,
) -> (DigestAiDomain, Vec<QuantitativeCurve>) {
    #[derive(Deserialize, Default)]
    #[serde(default, rename_all = "camelCase")]
    struct SessionsTotalsSlim {
        sessions_total: usize,
        distilled_total: usize,
        physical_gb: f64,
    }
    #[derive(Deserialize, Default)]
    #[serde(default)]
    struct SessionsLatestSlim {
        totals: Option<SessionsTotalsSlim>,
    }

    let paths = OutPaths::new(out_dir);
    let mut distilled_sessions = 0usize;
    let mut total_sessions = 0usize;
    let mut sessions_physical_gb = 0.0_f64;
    if let Ok(sess) = read_json_no_bom::<SessionsLatestSlim>(&paths.sessions_analytics_latest()) {
        if let Some(t) = sess.totals {
            total_sessions = t.sessions_total;
            distilled_sessions = t.distilled_total;
            sessions_physical_gb = t.physical_gb;
        }
    }

    #[cfg(feature = "sqlite-sessions")]
    {
        if let Some(res) = aggregate_ai_from_sqlite(
            out_dir,
            win,
            compare_prev,
            distilled_sessions,
            total_sessions,
            sessions_physical_gb,
        ) {
            return res;
        }
    }
    let _ = compare_prev;

    // Fallback for minimal builds (`maintd-user.exe`) or when SQLite is absent:
    // consume `token-analytics-latest.json` written by `maint distill` / `maint token-ledger` so AI KPIs never get zeroed out.
    if let Some(res) = aggregate_ai_from_cached_token_analytics(
        &paths.token_analytics_latest(),
        win,
        distilled_sessions,
        total_sessions,
        sessions_physical_gb,
    ) {
        return res;
    }

    let domain = DigestAiDomain {
        data_source: "cached_json".to_owned(),
        distilled_sessions,
        total_sessions,
        sessions_physical_gb: round_n(sessions_physical_gb, 2),
        ..Default::default()
    };
    (domain, Vec::new())
}

fn aggregate_ai_from_cached_token_analytics(
    token_path: &Path,
    win: &ComputedWindowBounds,
    distilled_sessions: usize,
    total_sessions: usize,
    sessions_physical_gb: f64,
) -> Option<(DigestAiDomain, Vec<QuantitativeCurve>)> {
    use super::types::DigestAiAgentSlice;

    #[derive(Deserialize, Default)]
    #[serde(default, rename_all = "camelCase")]
    struct TokenWindowSliceSlim {
        requests: i64,
        error_requests: i64,
        in_tokens: i64,
        out_tokens: i64,
        cache_read_tokens: i64,
        reasoning_tokens: i64,
        cache_hit_pct: f64,
        cost_usd: f64,
    }

    #[derive(Deserialize, Default)]
    #[serde(default, rename_all = "camelCase")]
    struct TokenAgentSliceSlim {
        agent: String,
        requests: i64,
        in_tokens: i64,
        out_tokens: i64,
        cache_read_tokens: i64,
        cache_hit_pct: f64,
        cost_usd: f64,
    }

    #[derive(Deserialize, Default)]
    #[serde(default, rename_all = "camelCase")]
    struct TokenDailySliceSlim {
        day: String,
        cache_hit_pct: f64,
        cost_usd: f64,
        requests: i64,
    }

    #[derive(Deserialize, Default)]
    #[serde(default, rename_all = "camelCase")]
    struct TokenAnalyticsLatestSlim {
        last24h: Option<TokenWindowSliceSlim>,
        last7d: Option<TokenWindowSliceSlim>,
        last30d: Option<TokenWindowSliceSlim>,
        all_time: Option<TokenWindowSliceSlim>,
        by_agent: Vec<TokenAgentSliceSlim>,
        daily14d: Vec<TokenDailySliceSlim>,
    }

    let tok = read_json_no_bom::<TokenAnalyticsLatestSlim>(token_path).ok()?;
    let w = if win.resolved.duration_hours <= 24.5 {
        tok.last24h
    } else if win.resolved.duration_hours <= 192.0 {
        tok.last7d
    } else if win.resolved.duration_hours <= 744.0 {
        tok.last30d
    } else {
        tok.all_time
    }?;
    let requests = w.requests;
    let error_requests = w.error_requests;
    let in_tokens = w.in_tokens;
    let out_tokens = w.out_tokens;
    let cache_read_tokens = w.cache_read_tokens;
    let reasoning_tokens = w.reasoning_tokens;
    let cache_hit_pct = w.cache_hit_pct;
    let cost_usd = round_n(w.cost_usd, 4);

    let top_agents: Vec<DigestAiAgentSlice> = tok
        .by_agent
        .into_iter()
        .filter(|a| !a.agent.is_empty())
        .take(6)
        .map(|a| DigestAiAgentSlice {
            agent: a.agent,
            requests: a.requests,
            in_tokens: a.in_tokens,
            out_tokens: a.out_tokens,
            cache_read_tokens: a.cache_read_tokens,
            cache_hit_pct: a.cache_hit_pct,
            cost_usd: round_n(a.cost_usd, 4),
        })
        .collect();

    let mut curves = Vec::new();
    if win.bucket_kind == "day" && !tok.daily14d.is_empty() {
        let mut ai_pts = Vec::with_capacity(win.resolved.bucket_keys.len());
        for bk in &win.resolved.bucket_keys {
            let lbl = short_bucket_label(bk, &win.bucket_kind);
            let entry = tok.daily14d.iter().find(|d| d.day == *bk);
            ai_pts.push(CurvePoint {
                bucket: bk.clone(),
                label: lbl,
                value: entry.map(|e| round_n(e.cache_hit_pct, 1)),
                prev_value: None,
                secondary: entry.map(|e| round_n(e.cost_usd, 2)),
                min: None,
                max: entry.map(|e| e.requests as f64),
            });
        }
        let ai_stats = summarize_series(&ai_pts, false, None, None);
        curves.push(QuantitativeCurve {
            id: "ai_cost_and_cache_hit".to_owned(),
            title: "AI Prompt Cache Hit% & Cost USD".to_owned(),
            domain: "ai_sessions".to_owned(),
            metric_kind: "ratio".to_owned(),
            aggregation: "mean".to_owned(),
            unit: "%".to_owned(),
            secondary_unit: Some("USD".to_owned()),
            thresholds: vec![CurveThreshold {
                label: "TARGET_85%".to_owned(),
                value: 85.0,
                severity: "green".to_owned(),
            }],
            points: ai_pts,
            stats: ai_stats,
        });
    }

    let domain = DigestAiDomain {
        data_source: "cached_token_analytics".to_owned(),
        requests,
        error_requests,
        in_tokens,
        out_tokens,
        cache_read_tokens,
        reasoning_tokens,
        cache_hit_pct,
        cost_usd,
        prev_cost_usd: 0.0,
        cost_delta_pct: None,
        distilled_sessions,
        total_sessions,
        sessions_physical_gb: round_n(sessions_physical_gb, 2),
        top_agents,
    };
    Some((domain, curves))
}

#[cfg(feature = "sqlite-sessions")]
fn aggregate_ai_from_sqlite(
    out_dir: &Path,
    win: &ComputedWindowBounds,
    compare_prev: bool,
    distilled_sessions: usize,
    total_sessions: usize,
    sessions_physical_gb: f64,
) -> Option<(DigestAiDomain, Vec<QuantitativeCurve>)> {
    use super::types::DigestAiAgentSlice;
    use maint_sessions::usage_ledger::{
        open_ledger_readonly, query_token_buckets_range, query_top_agents_range,
        query_window_stats_range, usage_ledger_db_path,
    };
    let db_p = usage_ledger_db_path(out_dir);
    if !db_p.is_file() {
        return None;
    }
    let con = open_ledger_readonly(&db_p).ok()?;
    let cur_from = win.from_utc.timestamp() as f64;
    let cur_to = win.to_utc.timestamp() as f64;
    let prev_from = win.prev_from_utc.timestamp() as f64;
    let prev_to = win.prev_to_utc.timestamp() as f64;

    let cur_s = query_window_stats_range(&con, cur_from, cur_to).ok()?;
    let prev_s = compare_prev
        .then(|| query_window_stats_range(&con, prev_from, prev_to).ok())
        .flatten();
    let bucket_rows = query_token_buckets_range(
        &con,
        cur_from,
        cur_to,
        win.tz_offset_minutes,
        win.bucket_kind == "hour",
    )
    .unwrap_or_default();
    let top_ag = query_top_agents_range(&con, cur_from, cur_to, 6)
        .unwrap_or_default()
        .into_iter()
        .map(|a| DigestAiAgentSlice {
            agent: a.agent,
            requests: a.requests,
            in_tokens: a.in_tokens,
            out_tokens: a.out_tokens,
            cache_read_tokens: a.cache_read_tokens,
            cache_hit_pct: a.cache_hit_pct,
            cost_usd: a.cost_usd,
        })
        .collect();

    let bucket_map: maint_core::FastHashMap<String, (i64, i64, i64, f64)> = bucket_rows
        .into_iter()
        .map(|(k, req, i_t, cr_t, cost)| (k, (req, i_t, cr_t, cost)))
        .collect();

    let mut ai_pts = Vec::with_capacity(win.resolved.bucket_keys.len());
    for bk in &win.resolved.bucket_keys {
        let lbl = short_bucket_label(bk, &win.bucket_kind);
        let entry = bucket_map.get(bk);
        let hit = entry.and_then(|&(_req, i_t, cr_t, _)| {
            let denom = i_t + cr_t;
            (denom > 0).then(|| round_n(cr_t as f64 * 100.0 / denom as f64, 1))
        });
        ai_pts.push(CurvePoint {
            bucket: bk.clone(),
            label: lbl,
            value: hit,
            prev_value: None,
            secondary: entry.map(|e| round_n(e.3, 2)),
            min: None,
            max: entry.map(|e| e.0 as f64),
        });
    }

    let prev_cost = prev_s.as_ref().map_or(0.0, |p| p.cost_usd);
    let cost_delta = prev_s
        .as_ref()
        .and_then(|p| delta_pct(cur_s.cost_usd, p.cost_usd));
    let ai_stats = summarize_series(
        &ai_pts,
        false,
        None,
        prev_s.as_ref().map(|p| p.cache_hit_pct),
    );

    let domain = DigestAiDomain {
        data_source: "sqlite_usage_ledger".to_owned(),
        requests: cur_s.requests,
        error_requests: cur_s.error_requests,
        in_tokens: cur_s.in_tokens,
        out_tokens: cur_s.out_tokens,
        cache_read_tokens: cur_s.cache_read_tokens,
        reasoning_tokens: cur_s.reasoning_tokens,
        cache_hit_pct: cur_s.cache_hit_pct,
        cost_usd: cur_s.cost_usd,
        prev_cost_usd: round_n(prev_cost, 4),
        cost_delta_pct: cost_delta,
        distilled_sessions,
        total_sessions,
        sessions_physical_gb: round_n(sessions_physical_gb, 2),
        top_agents: top_ag,
    };

    let curve = QuantitativeCurve {
        id: "ai_cost_and_cache_hit".to_owned(),
        title: "AI Prompt Cache Hit% & Cost USD".to_owned(),
        domain: "ai_sessions".to_owned(),
        metric_kind: "ratio".to_owned(),
        aggregation: "mean".to_owned(),
        unit: "%".to_owned(),
        secondary_unit: Some("USD".to_owned()),
        thresholds: vec![CurveThreshold {
            label: "TARGET_85%".to_owned(),
            value: 85.0,
            severity: "green".to_owned(),
        }],
        points: ai_pts,
        stats: ai_stats,
    };

    Some((domain, vec![curve]))
}

fn synthesize_insights(
    disk: &DigestDiskDomain,
    mem: &DigestMemCacheDomain,
    audit: &DigestAuditDomain,
    ai: &DigestAiDomain,
) -> Vec<DigestInsightItem> {
    let mut out = Vec::new();
    if let Some(dev_vol) = disk.volume_forecasts.iter().find(|v| v.role == "dev_drive") {
        if dev_vol.days_to_yellow.is_some_and(|d| d <= 3.0) {
            out.push(DigestInsightItem {
                code: "DIGEST-DEVDRIVE-RUNWAY".to_owned(),
                severity: "S2_MEDIUM".to_owned(),
                message: format!(
                    "Dev Drive {} has {:.2} GB free (burn {} GB/d, ~{:.1}d to yellow).",
                    dev_vol.drive,
                    dev_vol.free_gb,
                    dev_vol
                        .burn_gb_per_day
                        .map_or_else(|| "-".to_owned(), |b| format!("{b:.2}")),
                    dev_vol.days_to_yellow.unwrap_or(0.0)
                ),
            });
        }
    }
    if let Some(d) = disk.delta_pct {
        out.push(DigestInsightItem {
            code: "DIGEST-DISK-TREND".to_owned(),
            severity: "S0_INFO".to_owned(),
            message: format!(
                "Reclaimed {:.2} GB across {} runs ({:+.1}% vs previous equivalent window).",
                disk.reclaimed_gb, disk.runs, d
            ),
        });
    }
    if let Some(sb) = mem.min_standby_gb.filter(|&v| v < 4.5) {
        out.push(DigestInsightItem {
            code: "DIGEST-STANDBY-PRESSURE".to_owned(),
            severity: "S2_MEDIUM".to_owned(),
            message: format!(
                "Standby cache dipped to {:.2} GB with {} spike events.",
                sb, mem.spike_events
            ),
        });
    }
    if let Some(hr) = audit.healthy_rate_pct.filter(|&v| v < 80.0) {
        out.push(DigestInsightItem {
            code: "DIGEST-AUDIT-ATTENTION".to_owned(),
            severity: "S1_LOW".to_owned(),
            message: format!(
                "Audit HEALTHY pass rate is {:.1}% across {} runs (latest: {}).",
                hr,
                audit.runs,
                audit.latest_verdict.as_deref().unwrap_or("-")
            ),
        });
    }
    if ai.requests > 0 {
        out.push(DigestInsightItem {
            code: "DIGEST-AI-ECONOMICS".to_owned(),
            severity: "S0_INFO".to_owned(),
            message: format!(
                "AI workloads executed {} requests with {:.1}% prompt cache hit and ${:.2} cost.",
                ai.requests, ai.cache_hit_pct, ai.cost_usd
            ),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::super::window::bucket_key_for_dt;
    use super::*;
    use maint_core::{CivilDate, TimeDelta};

    #[test]
    fn dense_bucket_index_matches_bucket_key_for_dt() {
        let cfg = maint_core::config::TelemetryDigestCfg {
            timezone_mode: "offset".to_owned(),
            ..Default::default()
        };
        for (preset, tz_min) in [
            ("rolling_24h", 480i32),
            ("rolling_7d", -300),
            ("rolling_7d", 0),
        ] {
            let q = DigestWindowQuery {
                preset: Some(preset.to_owned()),
                tz_offset_minutes: Some(tz_min),
                ..Default::default()
            };
            let now = CivilDate::from_ymd_opt(2026, 12, 10)
                .and_then(|d| d.and_hms_utc(14, 30, 0, 0))
                .unwrap_or_else(UtcTimestamp::now);
            let Ok(win) = resolve_digest_window(&q, &cfg, now) else {
                continue;
            };
            let idx = DenseBucketIndex::from_window(&win);
            let mut probe = win.from_utc;
            while probe <= win.to_utc {
                let bk = bucket_key_for_dt(probe, win.tz_offset_minutes, &win.bucket_kind);
                let expected = win.resolved.bucket_keys.iter().position(|k| k == &bk);
                assert_eq!(
                    idx.index_of(probe),
                    expected,
                    "mismatch for preset={preset} tz={tz_min} probe={probe} bk={bk}"
                );
                probe = probe + TimeDelta::minutes(35);
            }
        }
    }
}
