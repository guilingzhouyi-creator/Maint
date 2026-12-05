use super::ledger_io::{gc_ledger_path, read_maint_gc_ledger};
use super::sync::sync_maint_gc_history;
use super::types::{
    GcAnalytics, GcCategorySummary, GcDailyPoint, GcDriveTotals, GcInsight, GcRecentRun,
    GcSourceSummary, GcSummary, VolumeRunwayForecast,
};
use crate::charts::{parse_utc_flex, round_n, val_f64, val_str};
use chrono::{DateTime, Utc};
use maint_core::config::{AutoGcCfg, Policy, DEFAULT_WATERMARK_YELLOW_GB};
use maint_core::discovery::maint_exe_display;
use maint_core::error::Result;
use maint_core::logging::read_any_log_lines;
use maint_win32::filesystem_ntfs::query_drive_free_gb;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

/// Compute multi-day GC analytics across disk, LZX, RAM & VRAM (`Get-MaintGcAnalytics`).
pub fn get_maint_gc_analytics(
    out_dir: &Path,
    main_dir: &Path,
    sync_history: bool,
    recent_limit: usize,
) -> Result<GcAnalytics> {
    if sync_history || !gc_ledger_path(out_dir).is_file() {
        sync_maint_gc_history(out_dir, main_dir, false)?;
    }

    let pol_opt = maint_core::pool::global_policy_pool()
        .snapshot_for(main_dir)
        .ok()
        .map(|s| s.policy);
    let sys_drv = pol_opt
        .as_deref()
        .map_or_else(|| "C:".to_owned(), Policy::resolved_system_drive);
    let dev_drv_opt = pol_opt
        .as_deref()
        .and_then(Policy::resolved_dev_drive_prefix);
    let rep_dir = out_dir.join("reports");
    let rows = read_maint_gc_ledger(out_dir);
    let now_utc = Utc::now();
    let cut_24h = now_utc - chrono::Duration::hours(24);
    let cut_7d = now_utc - chrono::Duration::days(7);

    struct VolDaySnap {
        ts: String,
        c: Option<f64>,
        r: Option<f64>,
    }
    struct VolPt {
        ts: String,
        dt: DateTime<Utc>,
        c_free: Option<f64>,
        r_free: Option<f64>,
    }
    let mut vol_by_day: BTreeMap<String, VolDaySnap> = BTreeMap::new();
    let mut vol_series: Vec<VolPt> = Vec::new();
    let mut add_vol_snap = |ts_raw: &str, c_free: Option<f64>, r_free: Option<f64>| {
        let Some(dt) = parse_utc_flex(ts_raw) else {
            return;
        };
        let ts_iso = dt.format("%Y-%m-%dT%H:%M:%SZ").to_string();
        let day = dt.format("%Y-%m-%d").to_string();
        let cur = vol_by_day.entry(day).or_insert_with(|| VolDaySnap {
            ts: ts_iso.clone(),
            c: c_free,
            r: r_free,
        });
        if ts_iso >= cur.ts {
            cur.ts = ts_iso.clone();
            if c_free.is_some() {
                cur.c = c_free;
            }
            if r_free.is_some() {
                cur.r = r_free;
            }
        } else {
            if cur.c.is_none() && c_free.is_some() {
                cur.c = c_free;
            }
            if cur.r.is_none() && r_free.is_some() {
                cur.r = r_free;
            }
        }
        vol_series.push(VolPt {
            ts: ts_iso,
            dt,
            c_free,
            r_free,
        });
    };

    for e in &rows {
        let c_v = e.system_free_after_gb.or(e.system_free_before_gb);
        let r_v = e.dev_free_after_gb.or(e.dev_free_before_gb);
        if c_v.is_some() || r_v.is_some() {
            add_vol_snap(&e.ts, c_v, r_v);
        }
    }
    for fname in ["history-metrics.jsonl", "runtime-trend.jsonl"] {
        if let Ok(lines) = read_any_log_lines(&rep_dir.join(fname)) {
            for ln in lines {
                let Ok(jo) = serde_json::from_str::<Value>(&ln) else {
                    continue;
                };
                let Some(ts_s) = val_str(&jo, "ts") else {
                    continue;
                };
                let cf = val_f64(&jo, "systemFreeGb");
                let rf = val_f64(&jo, "devFreeGb");
                if cf.is_some() || rf.is_some() {
                    add_vol_snap(&ts_s, cf, rf);
                }
            }
        }
    }

    let live_c = query_drive_free_gb(&sys_drv);
    let live_r = dev_drv_opt.as_deref().and_then(query_drive_free_gb);
    if live_c.is_some() || live_r.is_some() {
        add_vol_snap(
            &now_utc.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
            live_c,
            live_r,
        );
    }

    #[derive(Default)]
    struct DayAcc {
        disk_runs: usize,
        mem_runs: usize,
        disk_mb: f64,
        c_mb: f64,
        r_mb: f64,
        lzx_mb: f64,
        mem_mb: f64,
        vram_mb: f64,
        orphans: i64,
        traces: BTreeSet<String>,
    }
    #[derive(Default)]
    struct SrcAcc {
        source: String,
        runs: usize,
        disk_mb: f64,
        c_mb: f64,
        r_mb: f64,
        mem_mb: f64,
        vram_mb: f64,
    }
    struct CatAcc {
        category: String,
        realm: String,
        mb: f64,
        count: usize,
        max_mb: f64,
        last_ts: String,
        drives: BTreeSet<String>,
        samples: Vec<String>,
    }

    let mut day_map: BTreeMap<String, DayAcc> = BTreeMap::new();
    let mut drive_acc: HashMap<String, f64> = HashMap::new();
    let mut cat_acc: HashMap<String, CatAcc> = HashMap::new();
    let mut src_acc: HashMap<String, SrcAcc> = HashMap::new();
    let (mut tot_disk_mb, mut tot_lzx_mb, mut tot_mem_mb, mut tot_vram_mb) = (0.0, 0.0, 0.0, 0.0);
    let mut tot_orphans = 0i64;
    let sys_key = sys_drv.trim_end_matches(':');
    let inferred_alt = rows
        .iter()
        .flat_map(|e| e.by_drive_mb.keys())
        .find(|k| !k.eq_ignore_ascii_case(sys_key) && !k.eq_ignore_ascii_case("OTHER"))
        .cloned();
    let dev_key_owned = dev_drv_opt
        .as_deref()
        .map(|d| d.trim_end_matches(':').to_owned())
        .or(inferred_alt)
        .unwrap_or_default();
    let dev_key = dev_key_owned.as_str();
    let (mut last24_disk_mb, mut last7d_disk_mb, mut last24_mem_mb, mut last7d_mem_mb) =
        (0.0, 0.0, 0.0, 0.0);
    let (mut disk_runs, mut mem_runs) = (0usize, 0usize);
    let mut last_r_gc_ts: Option<DateTime<Utc>> = None;

    for e in &rows {
        let dm = day_map.entry(e.day.clone()).or_default();
        let trace_ref = if !e.op_id.is_empty() {
            e.op_id.clone()
        } else if !e.log_ref.is_empty() {
            Path::new(&e.log_ref)
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_owned()
        } else {
            e.source.clone()
        };
        if !trace_ref.is_empty() {
            dm.traces.insert(trace_ref);
        }
        let sa = src_acc.entry(e.source.clone()).or_insert_with(|| SrcAcc {
            source: e.source.clone(),
            ..Default::default()
        });
        sa.runs += 1;

        let dt = parse_utc_flex(&e.ts);
        let ts_iso = dt
            .map(|d| d.format("%Y-%m-%dT%H:%M:%SZ").to_string())
            .unwrap_or_else(|| e.ts.clone());

        if e.disk_reclaimed_mb > 0.0 || e.realm == "DISK" {
            disk_runs += 1;
            dm.disk_runs += 1;
            tot_disk_mb += e.disk_reclaimed_mb;
            dm.disk_mb += e.disk_reclaimed_mb;
            sa.disk_mb += e.disk_reclaimed_mb;
            if let Some(d_utc) = dt {
                if d_utc >= cut_24h {
                    last24_disk_mb += e.disk_reclaimed_mb;
                }
                if d_utc >= cut_7d {
                    last7d_disk_mb += e.disk_reclaimed_mb;
                }
            }
            for (dk, &dv) in &e.by_drive_mb {
                *drive_acc.entry(dk.clone()).or_insert(0.0) += dv;
                if dk == sys_key {
                    dm.c_mb += dv;
                    sa.c_mb += dv;
                } else if dk == dev_key {
                    dm.r_mb += dv;
                    sa.r_mb += dv;
                    if dv >= 50.0 {
                        if let Some(d_utc) = dt {
                            last_r_gc_ts = Some(d_utc);
                        }
                    }
                }
            }
            for (ck, &cv) in &e.by_category_mb {
                if is_lzx_category(ck) {
                    tot_lzx_mb += cv;
                    dm.lzx_mb += cv;
                }
                let ca = cat_acc.entry(ck.clone()).or_insert_with(|| CatAcc {
                    category: ck.clone(),
                    realm: "DISK".to_owned(),
                    mb: 0.0,
                    count: 0,
                    max_mb: 0.0,
                    last_ts: ts_iso.clone(),
                    drives: BTreeSet::new(),
                    samples: Vec::new(),
                });
                ca.mb += cv;
                ca.count += 1;
                if cv > ca.max_mb {
                    ca.max_mb = cv;
                }
                if ts_iso > ca.last_ts {
                    ca.last_ts = ts_iso.clone();
                }
            }
            for it in &e.items {
                let ck = if it.cat.is_empty() {
                    "Other"
                } else {
                    it.cat.as_str()
                };
                if let Some(ca) = cat_acc.get_mut(ck) {
                    if !it.drive.is_empty() {
                        ca.drives.insert(it.drive.clone());
                    }
                    if !it.target.is_empty()
                        && ca.samples.len() < 2
                        && !ca.samples.contains(&it.target)
                    {
                        ca.samples.push(it.target.clone());
                    }
                }
            }
        }
        if e.mem_reclaimed_mb > 0.0
            || e.vram_reclaimed_mb > 0.0
            || e.orphans_pruned > 0
            || e.realm == "MEM"
        {
            mem_runs += 1;
            dm.mem_runs += 1;
            tot_mem_mb += e.mem_reclaimed_mb;
            tot_vram_mb += e.vram_reclaimed_mb;
            tot_orphans += e.orphans_pruned;
            dm.mem_mb += e.mem_reclaimed_mb;
            dm.vram_mb += e.vram_reclaimed_mb;
            dm.orphans += e.orphans_pruned;
            sa.mem_mb += e.mem_reclaimed_mb;
            sa.vram_mb += e.vram_reclaimed_mb;
            if let Some(d_utc) = dt {
                if d_utc >= cut_24h {
                    last24_mem_mb += e.mem_reclaimed_mb + e.vram_reclaimed_mb;
                }
                if d_utc >= cut_7d {
                    last7d_mem_mb += e.mem_reclaimed_mb + e.vram_reclaimed_mb;
                }
            }
            for (ck, &cv) in &e.by_category_mb {
                let ca = cat_acc.entry(ck.clone()).or_insert_with(|| CatAcc {
                    category: ck.clone(),
                    realm: "MEM".to_owned(),
                    mb: 0.0,
                    count: 0,
                    max_mb: 0.0,
                    last_ts: ts_iso.clone(),
                    drives: BTreeSet::new(),
                    samples: Vec::new(),
                });
                ca.mb += cv;
                ca.count += 1;
                if cv > ca.max_mb {
                    ca.max_mb = cv;
                }
                if ts_iso > ca.last_ts {
                    ca.last_ts = ts_iso.clone();
                }
            }
        }
    }

    for vd in vol_by_day.keys() {
        day_map.entry(vd.clone()).or_insert_with(|| DayAcc {
            traces: BTreeSet::from(["audit/trend".to_owned()]),
            ..Default::default()
        });
    }

    let (mut cum_disk, mut cum_c, mut cum_r, mut cum_lzx, mut cum_mem, mut cum_vram) =
        (0.0, 0.0, 0.0, 0.0, 0.0, 0.0);
    let mut daily_series = Vec::new();
    for (day, dm) in &day_map {
        cum_disk += dm.disk_mb;
        cum_c += dm.c_mb;
        cum_r += dm.r_mb;
        cum_lzx += dm.lzx_mb;
        cum_mem += dm.mem_mb;
        cum_vram += dm.vram_mb;
        let vs = vol_by_day.get(day);
        daily_series.push(GcDailyPoint {
            day: day.clone(),
            disk_runs: dm.disk_runs,
            mem_runs: dm.mem_runs,
            disk_gb: round_n(dm.disk_mb / 1024.0, 2),
            disk_mb: round_n(dm.disk_mb, 1),
            c_gb: round_n(dm.c_mb / 1024.0, 2),
            r_gb: round_n(dm.r_mb / 1024.0, 2),
            lzx_mb: round_n(dm.lzx_mb, 1),
            cum_disk_gb: round_n(cum_disk / 1024.0, 2),
            cum_c_gb: round_n(cum_c / 1024.0, 2),
            cum_r_gb: round_n(cum_r / 1024.0, 2),
            cum_lzx_gb: round_n(cum_lzx / 1024.0, 2),
            mem_mb: round_n(dm.mem_mb, 1),
            vram_mb: round_n(dm.vram_mb, 1),
            cum_mem_vram_gb: round_n((cum_mem + cum_vram) / 1024.0, 2),
            orphans: dm.orphans,
            system_free_end_gb: vs.and_then(|s| s.c),
            dev_free_end_gb: vs.and_then(|s| s.r),
            traces: dm.traces.iter().take(4).cloned().collect(),
        });
    }

    let live_r_size = if pol_opt
        .as_ref()
        .is_some_and(|p| p.autogc.normalized_watermark_mode() == "pct")
    {
        dev_drv_opt.as_deref().and_then(|dd| {
            let want = dd.trim_end_matches(['\\', '/']);
            maint_win32::filesystem_ntfs::query_fixed_volumes()
                .into_iter()
                .find(|v| {
                    v.drive
                        .trim_end_matches(['\\', '/'])
                        .eq_ignore_ascii_case(want)
                })
                .map(|v| v.size_gb)
        })
    } else {
        None
    };

    let yellow_thresh = pol_opt.as_ref().map_or(DEFAULT_WATERMARK_YELLOW_GB, |p| {
        if p.autogc.normalized_watermark_mode() == "pct" {
            if let Some(sz) = live_r_size.filter(|&s| s > 0.0) {
                return round_n(sz * (p.autogc.resolved_watermark_yellow_pct() / 100.0), 2);
            }
        }
        p.autogc.resolved_watermark_yellow_gb()
    });
    // Configured secondary/Dev Drive burn rate & days to YELLOW threshold
    let mut ordered_vol: Vec<&VolPt> = vol_series
        .iter()
        .filter(|v| v.r_free.is_some() && (now_utc - v.dt).num_seconds() <= 7 * 86_400)
        .collect();
    ordered_vol.sort_by(|a, b| a.ts.cmp(&b.ts));
    let mut r_burn_per_day = None;
    let mut r_days_to_yellow = None;
    if ordered_vol.len() >= 2 {
        if let Some(live_r_v) = live_r {
            let mut used_post_gc = false;
            if let Some(lgc) = last_r_gc_ts {
                if let Some(anchor) = ordered_vol.iter().find(|v| v.dt >= lgc) {
                    let post_days = (now_utc - anchor.dt).num_seconds() as f64 / 86_400.0;
                    let post_drop = anchor.r_free.unwrap_or(0.0) - live_r_v;
                    if post_days >= 0.25 && post_drop > 0.3 {
                        r_burn_per_day = Some(round_n(post_drop / post_days, 2));
                        used_post_gc = true;
                    }
                }
            }
            if !used_post_gc {
                let obs_days = (now_utc - ordered_vol[0].dt).num_seconds() as f64 / 86_400.0;
                if obs_days >= 0.25 {
                    let mut net_consume = 0.0;
                    let mut active_span = 0.0;
                    for pair in ordered_vol.windows(2) {
                        let dt_step = (pair[1].dt - pair[0].dt).num_seconds() as f64 / 86_400.0;
                        if dt_step <= 0.0 {
                            continue;
                        }
                        let d_r = pair[0].r_free.unwrap_or(0.0) - pair[1].r_free.unwrap_or(0.0);
                        if d_r < -0.25 {
                            continue;
                        }
                        net_consume += d_r;
                        active_span += dt_step;
                    }
                    if active_span >= 0.25 && net_consume > 0.3 {
                        r_burn_per_day = Some(round_n(net_consume / active_span, 2));
                    }
                }
            }
            if let Some(burn) = r_burn_per_day {
                if burn > 0.01 {
                    let headroom = live_r_v - yellow_thresh;
                    r_days_to_yellow = Some(if headroom <= 0.0 {
                        0.0
                    } else {
                        round_n(headroom / burn, 1)
                    });
                }
            }
        }
    }

    let c_burn_per_day: Option<f64> = {
        let mut ordered_c: Vec<&VolPt> = vol_series
            .iter()
            .filter(|v| v.c_free.is_some() && (now_utc - v.dt).num_seconds() <= 7 * 86_400)
            .collect();
        ordered_c.sort_by(|a, b| a.ts.cmp(&b.ts));
        let mut out_b = None;
        if ordered_c.len() >= 2 {
            let mut net_c = 0.0;
            let mut span_c = 0.0;
            for pair in ordered_c.windows(2) {
                let dt_step = (pair[1].dt - pair[0].dt).num_seconds() as f64 / 86_400.0;
                if dt_step <= 0.0 {
                    continue;
                }
                let d_c = pair[0].c_free.unwrap_or(0.0) - pair[1].c_free.unwrap_or(0.0);
                if d_c < -0.25 {
                    continue;
                }
                net_c += d_c;
                span_c += dt_step;
            }
            if span_c >= 0.25 && net_c > 0.2 {
                out_b = Some(round_n(net_c / span_c, 2));
            }
        }
        out_b
    };

    let fixed_vols_now = maint_win32::filesystem_ntfs::query_fixed_volumes();
    let gov_burn_emas: BTreeMap<String, f64> = maint_core::sync::read_json_no_bom::<Value>(
        &maint_core::OutPaths::new(out_dir).runtime_governor_state(),
    )
    .ok()
    .and_then(|v| v.get("volumeBurnEmas").cloned())
    .and_then(|v| serde_json::from_value(v).ok())
    .unwrap_or_default();

    let mut volume_forecasts: Vec<VolumeRunwayForecast> = Vec::new();
    if let Some(cf) = live_c {
        let c_y = pol_opt
            .as_ref()
            .map_or(20.0, |p| p.thresholds.resolved_m1_healthy_gb());
        let c_r = pol_opt
            .as_ref()
            .map_or(10.0, |p| p.thresholds.resolved_m1_full_gb());
        let eff_c_burn = c_burn_per_day.or_else(|| gov_burn_emas.get(&sys_drv).copied());
        let c_days = eff_c_burn.and_then(|b| {
            (b > 0.01).then(|| {
                if cf <= c_y {
                    0.0
                } else {
                    round_n((cf - c_y) / b, 1)
                }
            })
        });
        volume_forecasts.push(VolumeRunwayForecast {
            drive: sys_drv.clone(),
            role: "system",
            free_gb: round_n(cf, 2),
            yellow_gb: c_y,
            red_gb: c_r,
            burn_gb_per_day: eff_c_burn,
            days_to_yellow: c_days,
            watermark: if cf < c_r {
                "RED"
            } else if cf < c_y {
                "YELLOW"
            } else {
                "GREEN"
            },
        });
    }
    if let (Some(dd), Some(rf)) = (&dev_drv_opt, live_r) {
        let red_lim = pol_opt
            .as_ref()
            .map_or(20.0, |p| p.autogc.resolved_watermark_red_gb());
        let wm_s = if rf < red_lim {
            "RED"
        } else if rf < yellow_thresh {
            "YELLOW"
        } else {
            "GREEN"
        };
        let eff_r_burn = r_burn_per_day.or_else(|| gov_burn_emas.get(dd).copied());
        volume_forecasts.push(VolumeRunwayForecast {
            drive: dd.clone(),
            role: "dev_drive",
            free_gb: round_n(rf, 2),
            yellow_gb: round_n(yellow_thresh, 2),
            red_gb: round_n(red_lim, 2),
            burn_gb_per_day: eff_r_burn,
            days_to_yellow: r_days_to_yellow,
            watermark: wm_s,
        });
    }
    if let Some(ref pol) = pol_opt {
        let wy = pol.autogc.resolved_data_drive_yellow_gb();
        let wr = pol.autogc.resolved_data_drive_red_gb();
        for wd in pol.autogc.resolved_watched_data_drives() {
            if wd.eq_ignore_ascii_case(&sys_drv)
                || dev_drv_opt
                    .as_deref()
                    .is_some_and(|d| d.eq_ignore_ascii_case(&wd))
            {
                continue;
            }
            if let Some(v) = fixed_vols_now.iter().find(|vol| {
                vol.drive
                    .trim_end_matches(['\\', '/'])
                    .eq_ignore_ascii_case(&wd)
            }) {
                let d_burn = gov_burn_emas.get(&wd).copied();
                let d_days = d_burn.and_then(|b| {
                    (b > 0.01).then(|| {
                        if v.free_gb <= wy {
                            0.0
                        } else {
                            round_n((v.free_gb - wy) / b, 1)
                        }
                    })
                });
                volume_forecasts.push(VolumeRunwayForecast {
                    drive: wd,
                    role: "watched_data",
                    free_gb: round_n(v.free_gb, 2),
                    yellow_gb: wy,
                    red_gb: wr,
                    burn_gb_per_day: d_burn,
                    days_to_yellow: d_days,
                    watermark: if v.free_gb < wr {
                        "RED"
                    } else if v.free_gb < wy {
                        "YELLOW"
                    } else {
                        "GREEN"
                    },
                });
            }
        }
    }

    let (mut pending_safe_gb, mut pending_total_gb, mut watermark, mut ag_gen) =
        (None, None, "UNKNOWN".to_owned(), None);
    if let Ok(ag) = maint_core::sync::read_json_no_bom::<Value>(&rep_dir.join("autogc-latest.json"))
    {
        if let Some(sum) = ag.get("summary") {
            pending_safe_gb = val_f64(sum, "safeImmediateGb");
            pending_total_gb = val_f64(sum, "reclaimableGb");
        }
        if let Some(w) = val_str(&ag, "watermark") {
            watermark = w;
        }
        ag_gen = val_str(&ag, "generatedAt")
            .and_then(|s| parse_utc_flex(&s))
            .map(|d| d.format("%Y-%m-%dT%H:%M:%SZ").to_string());
    }
    watermark = resolve_live_watermark_with_size(
        live_r,
        live_r_size,
        &watermark,
        pol_opt.as_ref().map(|p| &p.autogc),
    );

    let mut cats: Vec<CatAcc> = cat_acc.into_values().collect();
    maint_core::sort_by_f64_key(&mut cats, true, |c| c.mb);
    let by_category: Vec<GcCategorySummary> = cats
        .into_iter()
        .map(|c| {
            let denom = if c.realm == "DISK" {
                tot_disk_mb
            } else {
                (tot_mem_mb + tot_vram_mb).max(1.0)
            };
            GcCategorySummary {
                category: c.category,
                realm: c.realm,
                drives: c.drives.into_iter().collect(),
                mb: round_n(c.mb, 1),
                gb: round_n(c.mb / 1024.0, 2),
                share_pct: if denom > 0.0 {
                    round_n(c.mb / denom * 100.0, 1)
                } else {
                    0.0
                },
                count: c.count,
                max_mb: round_n(c.max_mb, 1),
                last_ts: c.last_ts,
                samples: c.samples,
            }
        })
        .collect();

    let mut srcs: Vec<SrcAcc> = src_acc.into_values().collect();
    srcs.sort_unstable_by(|a, b| {
        b.disk_mb
            .total_cmp(&a.disk_mb)
            .then_with(|| b.mem_mb.total_cmp(&a.mem_mb))
    });
    let by_source: Vec<GcSourceSummary> = srcs
        .into_iter()
        .map(|s| GcSourceSummary {
            source: s.source,
            runs: s.runs,
            disk_gb: round_n(s.disk_mb / 1024.0, 2),
            c_gb: round_n(s.c_mb / 1024.0, 2),
            r_gb: round_n(s.r_mb / 1024.0, 2),
            mem_gb: round_n(s.mem_mb / 1024.0, 2),
            vram_gb: round_n(s.vram_mb / 1024.0, 2),
        })
        .collect();

    let skip_r = rows.len().saturating_sub(recent_limit);
    let mut recent_runs: Vec<GcRecentRun> = rows[skip_r..]
        .iter()
        .map(|e| {
            let drv_txt = if !e.by_drive_mb.is_empty() {
                e.by_drive_mb
                    .iter()
                    .map(|(k, v)| format!("{k}:{}M", round_n(*v, 1)))
                    .collect::<Vec<_>>()
                    .join(",")
            } else if e.realm == "MEM" {
                "MEM".to_owned()
            } else {
                "-".to_owned()
            };
            let top_txt = if !e.items.is_empty() {
                e.items
                    .iter()
                    .take(2)
                    .map(|it| format!("{}:{}M", it.cat, round_n(it.mb, 1)))
                    .collect::<Vec<_>>()
                    .join("; ")
            } else {
                "-".to_owned()
            };
            let fmt_pair = |before: Option<f64>, after: Option<f64>| -> String {
                match (before, after) {
                    (Some(b), Some(a)) => format!("{b}->{a}G"),
                    (None, Some(a)) => format!("->{a}G"),
                    (Some(b), None) => format!("{b}G"),
                    _ => "-".to_owned(),
                }
            };
            GcRecentRun {
                ts: e.ts.clone(),
                source: e.source.clone(),
                mode: e.mode.clone(),
                realm: e.realm.clone(),
                drives: drv_txt,
                disk_mb: e.disk_reclaimed_mb,
                mem_mb: e.mem_reclaimed_mb,
                vram_mb: e.vram_reclaimed_mb,
                system_free: fmt_pair(e.system_free_before_gb, e.system_free_after_gb),
                dev_free: fmt_pair(e.dev_free_before_gb, e.dev_free_after_gb),
                top_items: top_txt,
                op_id: e.op_id.clone(),
                log_ref: e.log_ref.clone(),
            }
        })
        .collect();
    recent_runs.sort_by(|a, b| b.ts.cmp(&a.ts));

    let mut insights = Vec::new();
    if let Some(days) = r_days_to_yellow {
        if days <= 2.0 {
            let dev_label = dev_drv_opt.as_deref().unwrap_or("DevDrive");
            let yellow_gb = yellow_thresh;
            insights.push(GcInsight {
                code: "GC-RDRIVE-RUNWAY".to_owned(),
                sev: "S2_MEDIUM".to_owned(),
                msg: format!(
                    "{dev_label} Dev Drive 当前可用 {}GB（近期净耗 {}GB/d），预计 {days} 天触发 {yellow_gb}GB YELLOW 水位",
                    live_r.unwrap_or(0.0),
                    r_burn_per_day.unwrap_or(0.0)
                ),
                cmd: format!("{} autogc --agent-summary", maint_exe_display()),
            });
        }
    }
    if let Some(safe) = pending_safe_gb {
        if safe > 0.5 {
            insights.push(GcInsight {
                code: "GC-SAFE-PENDING".to_owned(),
                sev: "S1_LOW".to_owned(),
                msg: format!(
                    "当前存在可直接清理的安全待回收缓存 {safe}GB（总可回收 {}GB）",
                    pending_total_gb.unwrap_or(safe)
                ),
                cmd: format!(
                    "{} autogc --all-safe --approve --agent-summary",
                    maint_exe_display()
                ),
            });
        }
    }
    if tot_lzx_mb >= 500.0 {
        insights.push(GcInsight {
            code: "GC-LZX-EFFICIENCY".to_owned(),
            sev: "S0_INFO".to_owned(),
            msg: format!(
                "NTFS LZX 无损透明压缩已累计净省 {sys_drv} 盘 {} GB（零信息损失）",
                round_n(tot_lzx_mb / 1024.0, 2)
            ),
            cmd: String::new(),
        });
    }

    let c_mb_tot = *drive_acc.get(sys_key).unwrap_or(&0.0);
    let r_mb_tot = *drive_acc.get(dev_key).unwrap_or(&0.0);
    let other_mb_tot: f64 = drive_acc
        .iter()
        .filter(|(k, _)| k.as_str() != sys_key && k.as_str() != dev_key)
        .map(|(_, v)| *v)
        .sum();

    Ok(GcAnalytics {
        schema_version: "1.0".to_owned(),
        generated_at: now_utc.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        contract: "tz=UTC-ISO8601; units=GB/MB; dedup=eventId+opId+logRef; realms=DISK+MEM; traceableTo=gc-ledger.jsonl+rawLogs".to_owned(),
        summary: GcSummary {
            days_observed: daily_series.len(),
            first_day: daily_series.first().map(|d| d.day.clone()),
            last_day: daily_series.last().map(|d| d.day.clone()),
            total_events: rows.len(),
            disk_runs,
            mem_runs,
            cum_disk_gb: round_n(tot_disk_mb / 1024.0, 2),
            cum_disk_mb: round_n(tot_disk_mb, 1),
            cum_c_gb: round_n(c_mb_tot / 1024.0, 2),
            cum_r_gb: round_n(r_mb_tot / 1024.0, 2),
            cum_other_gb: round_n(other_mb_tot / 1024.0, 2),
            cum_lzx_gb: round_n(tot_lzx_mb / 1024.0, 2),
            cum_mem_gb: round_n(tot_mem_mb / 1024.0, 2),
            cum_vram_gb: round_n(tot_vram_mb / 1024.0, 2),
            orphans_pruned: tot_orphans,
            last_24h_disk_gb: round_n(last24_disk_mb / 1024.0, 2),
            last_7d_disk_gb: round_n(last7d_disk_mb / 1024.0, 2),
            avg_daily_7d_gb: round_n((last7d_disk_mb / 1024.0) / 7.0, 2),
            last_24h_mem_gb: round_n(last24_mem_mb / 1024.0, 2),
            last_7d_mem_gb: round_n(last7d_mem_mb / 1024.0, 2),
            live_system_free_gb: live_c,
            live_dev_free_gb: live_r,
            watermark,
            pending_safe_gb,
            pending_total_gb,
            auto_gc_updated_at: ag_gen,
            r_burn_rate_gb_day: r_burn_per_day,
            r_days_to_yellow,
            volume_forecasts,
        },
        by_drive: GcDriveTotals {
            c_gb: round_n(c_mb_tot / 1024.0, 2),
            r_gb: round_n(r_mb_tot / 1024.0, 2),
            other_gb: round_n(other_mb_tot / 1024.0, 2),
        },
        by_source,
        by_category,
        daily_series,
        recent_runs,
        insights,
    })
}

/// Match canonical `*NtfsCompact` categories as well as legacy `"LZX Compact"` ledger entries.
#[must_use]
pub(crate) fn is_lzx_category(cat: &str) -> bool {
    cat.contains("NtfsCompact") || cat == "LZX Compact"
}

/// Resolve Dev Drive watermark dynamically from live free space instead of stale `autogc-latest.json`.
#[must_use]
pub(crate) fn resolve_live_watermark_with_size(
    live_r: Option<f64>,
    live_r_size: Option<f64>,
    cached_watermark: &str,
    autogc_cfg: Option<&AutoGcCfg>,
) -> String {
    if live_r.is_some() {
        let default_cfg = AutoGcCfg::default();
        let cfg = autogc_cfg.unwrap_or(&default_cfg);
        return crate::autogc::evaluate_dev_watermark(live_r, live_r_size, cfg).to_owned();
    }
    if cached_watermark.trim().is_empty() {
        "UNKNOWN".to_owned()
    } else {
        cached_watermark.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::{is_lzx_category, resolve_live_watermark_with_size};
    use maint_core::config::AutoGcCfg;

    #[test]
    fn is_lzx_category_accepts_canonical_and_legacy_names() {
        assert!(is_lzx_category("AgentNtfsCompact"));
        assert!(is_lzx_category("GeminiNtfsCompact"));
        assert!(is_lzx_category("LZX Compact"));
        assert!(!is_lzx_category("CargoSweep"));
    }

    #[test]
    fn resolve_live_watermark_overrides_stale_cached_value_when_live_probe_present() {
        let cfg = AutoGcCfg {
            watermark_yellow_gb: 35.0,
            watermark_red_gb: 20.0,
            ..Default::default()
        };
        assert_eq!(
            resolve_live_watermark_with_size(Some(47.39), None, "YELLOW", Some(&cfg)),
            "GREEN"
        );
        assert_eq!(
            resolve_live_watermark_with_size(Some(28.5), None, "GREEN", Some(&cfg)),
            "YELLOW"
        );
        assert_eq!(
            resolve_live_watermark_with_size(Some(16.0), None, "GREEN", Some(&cfg)),
            "RED"
        );
        assert_eq!(
            resolve_live_watermark_with_size(None, None, "YELLOW", Some(&cfg)),
            "YELLOW"
        );
    }
}
