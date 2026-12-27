use super::super::types::StorageReclaimRecentRun;
use super::raw_types::{
    CatAcc, DayAcc, RawReclaimLedgerLine, SrcAcc, VolDaySnap, record_category_rollup,
};
use maint_core::FastHashMap;
use maint_core::logging::parse_utc_datetime as parse_utc_flex;
use maint_core::math::round_n;
use maint_core::{TimeDelta, UtcTimestamp};
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::Path;

pub(super) struct IngestedLedgerState {
    pub day_map: BTreeMap<String, DayAcc>,
    pub vol_acc: BTreeMap<String, f64>,
    pub cat_acc: FastHashMap<String, CatAcc>,
    pub src_acc: FastHashMap<String, SrcAcc>,
    pub vol_by_day: BTreeMap<String, VolDaySnap>,
    pub vol_series: Vec<super::forecasts::VolPt>,
    pub tot_disk_mib: f64,
    pub tot_lzx_mib: f64,
    pub tot_mem_mib: f64,
    pub tot_vram_mib: f64,
    pub tot_orphans: i64,
    pub last24_disk_mib: f64,
    pub last7d_disk_mib: f64,
    pub last24_mem_mib: f64,
    pub last7d_mem_mib: f64,
    pub disk_runs: usize,
    pub mem_runs: usize,
    pub total_events: usize,
    pub last_dev_reclaim_ts: Option<UtcTimestamp>,
    pub recent_runs: Vec<StorageReclaimRecentRun>,
}

impl IngestedLedgerState {
    pub(super) fn add_vol_snap(
        &mut self,
        ts_raw: &str,
        sys_free: Option<f64>,
        dev_free: Option<f64>,
    ) {
        let Some(dt) = parse_utc_flex(ts_raw) else {
            return;
        };
        let ts_iso = dt.to_iso_z();
        let day_slice = ts_iso.get(..10).unwrap_or(ts_iso.as_str());
        if let Some(cur) = self.vol_by_day.get_mut(day_slice) {
            if ts_iso >= cur.ts {
                cur.ts.clear();
                cur.ts.push_str(&ts_iso);
                if sys_free.is_some() {
                    cur.sys_gib = sys_free;
                }
                if dev_free.is_some() {
                    cur.dev_gib = dev_free;
                }
            } else {
                if cur.sys_gib.is_none() && sys_free.is_some() {
                    cur.sys_gib = sys_free;
                }
                if cur.dev_gib.is_none() && dev_free.is_some() {
                    cur.dev_gib = dev_free;
                }
            }
        } else {
            self.vol_by_day.insert(
                day_slice.to_owned(),
                VolDaySnap {
                    ts: ts_iso.clone(),
                    sys_gib: sys_free,
                    dev_gib: dev_free,
                },
            );
        }
        self.vol_series.push(super::forecasts::VolPt {
            ts: ts_iso,
            dt,
            sys_free,
            dev_free,
        });
    }
}

fn fmt_gib_pair(before: Option<f64>, after: Option<f64>) -> String {
    match (before, after) {
        (Some(b), Some(a)) => format!("{b:.2}->{a:.2} GiB"),
        (None, Some(a)) => format!("->{a:.2} GiB"),
        (Some(b), None) => format!("{b:.2} GiB"),
        _ => "-".to_owned(),
    }
}

pub(super) fn ingest_ledger_and_vol_snapshots(
    lp: &Path,
    history_metrics: &Path,
    runtime_trend: &Path,
    dev_key: &str,
    now_utc: UtcTimestamp,
    recent_limit: usize,
) -> IngestedLedgerState {
    let cut_24h = now_utc - TimeDelta::hours(24);
    let cut_7d = now_utc - TimeDelta::days(7);
    let mut st = IngestedLedgerState {
        day_map: BTreeMap::new(),
        vol_acc: BTreeMap::new(),
        cat_acc: FastHashMap::with_capacity_and_hasher(16, Default::default()),
        src_acc: FastHashMap::with_capacity_and_hasher(8, Default::default()),
        vol_by_day: BTreeMap::new(),
        vol_series: Vec::with_capacity(64),
        tot_disk_mib: 0.0,
        tot_lzx_mib: 0.0,
        tot_mem_mib: 0.0,
        tot_vram_mib: 0.0,
        tot_orphans: 0,
        last24_disk_mib: 0.0,
        last7d_disk_mib: 0.0,
        last24_mem_mib: 0.0,
        last7d_mem_mib: 0.0,
        disk_runs: 0,
        mem_runs: 0,
        total_events: 0,
        last_dev_reclaim_ts: None,
        recent_runs: Vec::with_capacity(recent_limit.min(64) + 1),
    };

    let _ = maint_core::logging::for_each_any_log_line(lp, |raw_ln| {
        let trimmed = raw_ln.trim_ascii();
        if trimmed.is_empty() {
            return;
        }
        let Ok(e) = maint_core::from_json_bytes::<RawReclaimLedgerLine<'_>>(trimmed.as_bytes())
        else {
            return;
        };
        if e.ts.is_empty() {
            return;
        }
        st.total_events += 1;
        let sys_v = e
            .system_free_after_gib
            .get()
            .or_else(|| e.system_free_before_gib.get());
        let dev_v = e
            .dev_free_after_gib
            .get()
            .or_else(|| e.dev_free_before_gib.get());
        if sys_v.is_some() || dev_v.is_some() {
            st.add_vol_snap(e.ts.as_ref(), sys_v, dev_v);
        }

        let dm = st.day_map.entry(e.day.as_ref().to_owned()).or_default();
        let trace_ref: &str = if !e.op_id.is_empty() {
            e.op_id.as_ref()
        } else if !e.log_ref.is_empty() {
            Path::new(e.log_ref.as_ref())
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
        } else {
            e.source.as_ref()
        };
        dm.traces.insert(trace_ref);

        let sa = st
            .src_acc
            .entry(e.source.as_ref().to_owned())
            .or_insert_with(|| SrcAcc {
                source: e.source.as_ref().to_owned(),
                ..Default::default()
            });
        sa.runs += 1;

        let dt = parse_utc_flex(e.ts.as_ref());
        let ts_iso_cow: Cow<'_, str> = match dt {
            Some(d) => {
                let iso = d.to_iso_z();
                if iso == e.ts.as_ref() {
                    Cow::Borrowed(e.ts.as_ref())
                } else {
                    Cow::Owned(iso)
                }
            }
            None => Cow::Borrowed(e.ts.as_ref()),
        };
        let ts_iso_ref = ts_iso_cow.as_ref();

        if e.disk_reclaimed_mib > 0.0 || e.realm == "DISK" {
            st.disk_runs += 1;
            dm.disk_runs += 1;
            st.tot_disk_mib += e.disk_reclaimed_mib;
            dm.disk_mib += e.disk_reclaimed_mib;
            sa.disk_mib += e.disk_reclaimed_mib;
            if let Some(d_utc) = dt {
                if d_utc >= cut_24h {
                    st.last24_disk_mib += e.disk_reclaimed_mib;
                }
                if d_utc >= cut_7d {
                    st.last7d_disk_mib += e.disk_reclaimed_mib;
                }
            }
            for (vk, dv) in &e.by_volume_mib {
                let vks = vk.as_ref();
                *st.vol_acc.entry(vks.to_owned()).or_insert(0.0) += *dv;
                *dm.by_volume_mib.entry(vks.to_owned()).or_insert(0.0) += *dv;
                *sa.by_volume_mib.entry(vks.to_owned()).or_insert(0.0) += *dv;
                if !dev_key.is_empty()
                    && vks.eq_ignore_ascii_case(dev_key)
                    && *dv >= 50.0
                    && let Some(d_utc) = dt
                {
                    st.last_dev_reclaim_ts = Some(d_utc);
                }
            }
            record_category_rollup(
                &mut st.cat_acc,
                &e.by_category_mib,
                "DISK",
                ts_iso_ref,
                Some(&mut st.tot_lzx_mib),
                Some(&mut dm.lzx_mib),
            );
            for it in &e.items {
                let ck = if it.category.is_empty() {
                    "Other"
                } else {
                    it.category.as_ref()
                };
                if let Some(ca) = st.cat_acc.get_mut(ck) {
                    if !it.volume_id.is_empty() && !ca.volumes.contains(it.volume_id.as_ref()) {
                        ca.volumes.insert(it.volume_id.as_ref().to_owned());
                    }
                    if !it.target.is_empty()
                        && ca.samples.len() < 2
                        && !ca.samples.iter().any(|s| s == it.target.as_ref())
                    {
                        ca.samples.push(it.target.as_ref().to_owned());
                    }
                }
            }
        }
        if e.mem_reclaimed_mib > 0.0
            || e.vram_reclaimed_mib > 0.0
            || e.orphans_pruned > 0
            || e.realm == "MEM"
        {
            st.mem_runs += 1;
            dm.mem_runs += 1;
            st.tot_mem_mib += e.mem_reclaimed_mib;
            st.tot_vram_mib += e.vram_reclaimed_mib;
            st.tot_orphans += e.orphans_pruned;
            dm.mem_mib += e.mem_reclaimed_mib;
            dm.vram_mib += e.vram_reclaimed_mib;
            dm.orphans += e.orphans_pruned;
            sa.mem_mib += e.mem_reclaimed_mib;
            sa.vram_mib += e.vram_reclaimed_mib;
            if let Some(d_utc) = dt {
                if d_utc >= cut_24h {
                    st.last24_mem_mib += e.mem_reclaimed_mib + e.vram_reclaimed_mib;
                }
                if d_utc >= cut_7d {
                    st.last7d_mem_mib += e.mem_reclaimed_mib + e.vram_reclaimed_mib;
                }
            }
            record_category_rollup(
                &mut st.cat_acc,
                &e.by_category_mib,
                "MEM",
                ts_iso_ref,
                None,
                None,
            );
        }

        if recent_limit > 0
            && (st.recent_runs.len() < recent_limit
                || st.recent_runs.iter().any(|r| e.ts.as_ref() > r.ts.as_str()))
        {
            let vol_txt = if !e.by_volume_mib.is_empty() {
                let mut s = String::with_capacity(e.by_volume_mib.len() * 14);
                for (idx, (k, v)) in e.by_volume_mib.iter().enumerate() {
                    if idx > 0 {
                        s.push(',');
                    }
                    let _ = write!(s, "{k}:{:.1} MiB", round_n(*v, 1));
                }
                s
            } else if e.realm == "MEM" {
                "MEM".to_owned()
            } else {
                "-".to_owned()
            };
            let top_txt = if !e.items.is_empty() {
                let mut s = String::with_capacity(32);
                for (idx, it) in e.items.iter().take(2).enumerate() {
                    if idx > 0 {
                        s.push_str("; ");
                    }
                    let _ = write!(s, "{}:{:.1} MiB", it.category, round_n(it.mib, 1));
                }
                s
            } else {
                "-".to_owned()
            };
            let run = StorageReclaimRecentRun {
                ts: e.ts.into_owned(),
                source: e.source.into_owned(),
                mode: e.mode.into_owned(),
                realm: e.realm.into_owned(),
                volumes: vol_txt,
                disk_mib: e.disk_reclaimed_mib,
                mem_mib: e.mem_reclaimed_mib,
                vram_mib: e.vram_reclaimed_mib,
                system_free: fmt_gib_pair(
                    e.system_free_before_gib.get(),
                    e.system_free_after_gib.get(),
                ),
                dev_free: fmt_gib_pair(e.dev_free_before_gib.get(), e.dev_free_after_gib.get()),
                top_items: top_txt,
                op_id: e.op_id.into_owned(),
                log_ref: e.log_ref.into_owned(),
            };
            if st.recent_runs.len() < recent_limit {
                st.recent_runs.push(run);
            } else if let Some((min_idx, _)) = st
                .recent_runs
                .iter()
                .enumerate()
                .min_by(|(_, a), (_, b)| a.ts.cmp(&b.ts))
            {
                st.recent_runs[min_idx] = run;
            }
        }
    });

    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct HistVolSnapLine<'a> {
        #[serde(default)]
        ts: &'a str,
        #[serde(default)]
        system_free_gib: Option<f64>,
        #[serde(default)]
        dev_free_gib: Option<f64>,
    }
    let _ = maint_core::logging::for_each_any_log_line(history_metrics, |ln| {
        if !ln.contains("systemFreeGib") && !ln.contains("devFreeGib") {
            return;
        }
        if let Ok(row) = maint_core::from_json_bytes::<HistVolSnapLine<'_>>(ln.as_bytes())
            && !row.ts.is_empty()
            && (row.system_free_gib.is_some() || row.dev_free_gib.is_some())
        {
            st.add_vol_snap(row.ts, row.system_free_gib, row.dev_free_gib);
        }
    });

    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct TrendVolSnapLine<'a> {
        #[serde(default)]
        ts: &'a str,
        #[serde(default)]
        system_free_gb: Option<f64>,
        #[serde(default)]
        dev_free_gb: Option<f64>,
    }
    let _ = maint_core::logging::for_each_any_log_line(runtime_trend, |ln| {
        if !ln.contains("systemFreeGb") && !ln.contains("devFreeGb") {
            return;
        }
        if let Ok(row) = maint_core::from_json_bytes::<TrendVolSnapLine<'_>>(ln.as_bytes())
            && !row.ts.is_empty()
            && (row.system_free_gb.is_some() || row.dev_free_gb.is_some())
        {
            st.add_vol_snap(row.ts, row.system_free_gb, row.dev_free_gb);
        }
    });
    st
}
