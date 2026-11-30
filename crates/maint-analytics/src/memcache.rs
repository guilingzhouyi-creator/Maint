use crate::charts::{
    ascii_bar, ascii_line_chart, parse_utc_flex, quantile, round_n, val_bool, val_f64, val_str,
    val_str_arr, AsciiLineChartOpts,
};
use chrono::{DateTime, Duration, Utc};
use maint_core::config::Policy;
use maint_core::error::Result;
use maint_core::sync::{path_mutex_name, with_named_mutex, write_atomic_utf8};
use serde::Serialize;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

fn read_jsonl_safe(path: &Path) -> Vec<Value> {
    if !path.is_file() {
        return Vec::new();
    }
    let Ok(raw) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    raw.lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str::<Value>(l.trim_start_matches('\u{FEFF}')).ok())
        .collect()
}

#[derive(Debug, Clone, Serialize)]
pub struct TrendSaveResult {
    pub saved: bool,
    pub deduped: bool,
    pub rows: usize,
}

/// Append or dedup-replace latest scheduled entry into `runtime-trend.jsonl`, keeping at most `max_rows` lines.
pub fn save_maint_runtime_trend_entry(
    trend_path: &Path,
    entry: &Value,
    max_rows: usize,
    min_scheduled_interval_sec: f64,
) -> Result<TrendSaveResult> {
    if let Some(parent) = trend_path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let entry_json = serde_json::to_string(entry)?;
    let mtx = path_mutex_name(&trend_path.to_string_lossy());
    with_named_mutex(&mtx, 2500, || {
        let new_reason = val_str(entry, "reason").unwrap_or_default();
        let new_dt = val_str(entry, "ts").and_then(|s| parse_utc_flex(&s));

        if !trend_path.is_file() {
            write_atomic_utf8(trend_path, &format!("{entry_json}\n"))?;
            return Ok(TrendSaveResult {
                saved: true,
                deduped: false,
                rows: 1,
            });
        }

        // Fast tail scan to decide O(1) append vs full dedup/trim rewrite
        if let Ok(mut f) = File::open(trend_path) {
            let len = f.metadata().map(|m| m.len()).unwrap_or(0);
            if len > 0 {
                let tail_sz = len.min(32_768) as usize;
                let mut tail_buf = vec![0u8; tail_sz];
                if f.seek(SeekFrom::End(-(tail_sz as i64))).is_ok()
                    && f.read_exact(&mut tail_buf).is_ok()
                {
                    let ends_with_lf = tail_buf.last().copied() == Some(b'\n');
                    let tail_str = String::from_utf8_lossy(&tail_buf);
                    let last_line = tail_str
                        .trim_start_matches('\u{FEFF}')
                        .lines()
                        .rev()
                        .find(|l| !l.trim().is_empty())
                        .unwrap_or("");
                    let mut dedup_fast = false;
                    if min_scheduled_interval_sec > 0.0 && new_reason == "scheduled" {
                        if let (Some(ndt), Ok(last_obj)) =
                            (new_dt, serde_json::from_str::<Value>(last_line))
                        {
                            let l_reason = val_str(&last_obj, "reason").unwrap_or_default();
                            if l_reason.is_empty() || l_reason == "scheduled" {
                                if let Some(ldt) =
                                    val_str(&last_obj, "ts").and_then(|s| parse_utc_flex(&s))
                                {
                                    let delta_s = (ndt - ldt).num_milliseconds() as f64 / 1000.0;
                                    if delta_s >= 0.0 && delta_s < min_scheduled_interval_sec {
                                        dedup_fast = true;
                                    }
                                }
                            }
                        }
                    }
                    if !dedup_fast && ends_with_lf {
                        let _ = f.seek(SeekFrom::Start(0));
                        let mut lf_count = 0usize;
                        let mut buf = [0u8; 65_536];
                        while let Ok(n) = f.read(&mut buf) {
                            if n == 0 {
                                break;
                            }
                            lf_count += buf[..n].iter().filter(|&&b| b == b'\n').count();
                        }
                        if lf_count > 0 && (max_rows == 0 || lf_count < max_rows) {
                            drop(f);
                            let mut af = OpenOptions::new()
                                .create(true)
                                .append(true)
                                .open(trend_path)?;
                            af.write_all(format!("{entry_json}\n").as_bytes())?;
                            return Ok(TrendSaveResult {
                                saved: true,
                                deduped: false,
                                rows: lf_count + 1,
                            });
                        }
                    }
                }
            }
        }

        let mut rows: Vec<String> = std::fs::read_to_string(trend_path)
            .unwrap_or_default()
            .trim_start_matches('\u{FEFF}')
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(ToOwned::to_owned)
            .collect();
        let mut deduped = false;
        if min_scheduled_interval_sec > 0.0 && new_reason == "scheduled" {
            if let (Some(ndt), Some(last_line)) = (new_dt, rows.last()) {
                if let Ok(last_obj) = serde_json::from_str::<Value>(last_line) {
                    let l_reason = val_str(&last_obj, "reason").unwrap_or_default();
                    if l_reason.is_empty() || l_reason == "scheduled" {
                        if let Some(ldt) = val_str(&last_obj, "ts").and_then(|s| parse_utc_flex(&s))
                        {
                            let delta_s = (ndt - ldt).num_milliseconds() as f64 / 1000.0;
                            if delta_s >= 0.0 && delta_s < min_scheduled_interval_sec {
                                if let Some(slot) = rows.last_mut() {
                                    *slot = entry_json.clone();
                                    deduped = true;
                                }
                            }
                        }
                    }
                }
            }
        }
        if !deduped {
            rows.push(entry_json);
        }
        if max_rows > 0 && rows.len() > max_rows {
            rows = rows.split_off(rows.len() - max_rows);
        }
        let body = if rows.is_empty() {
            String::new()
        } else {
            format!("{}\n", rows.join("\n"))
        };
        write_atomic_utf8(trend_path, &body)?;
        Ok(TrendSaveResult {
            saved: true,
            deduped,
            rows: rows.len(),
        })
    })
}

#[derive(Debug, Clone)]
struct TrendPt {
    ts: String,
    dt: DateTime<Utc>,
    day: String,
    hour_key: String,
    hour_label: String,
    used_gb: f64,
    commit_pct: f64,
    standby_gb: Option<f64>,
    is_cold_empty: bool,
    is_sb_squeezed: bool,
    free_zero_gb: Option<f64>,
    comp_mb: f64,
    sys_cache_mb: Option<f64>,
    pages_in_sec: f64,
    repurposed_sec: Option<f64>,
    copy_active: Option<bool>,
    likely_active_copy: bool,
    high_ops_copy: bool,
    copy_hit_pct: Option<f64>,
    copy_boot_pct: Option<f64>,
    soft_hit_pct: Option<f64>,
    soft_boot_pct: Option<f64>,
    regime: String,
    top3: Vec<String>,
    top_fam3: Vec<String>,
}

fn resolve_boot_segment(sorted: &[TrendPt], lookback_hours: i64) -> &[TrendPt] {
    let Some(last) = sorted.last() else {
        return &[];
    };
    let cutoff = last.dt - Duration::hours(lookback_hours);
    let mut start_idx = sorted.len() - 1;
    let mut i = sorted.len().saturating_sub(1);
    while i > 0 {
        let next = &sorted[i];
        let cur = &sorted[i - 1];
        if cur.dt < cutoff {
            break;
        }
        let gap_min = (next.dt - cur.dt).num_seconds() as f64 / 60.0;
        let jump_drop = cur.used_gb - next.used_gb;
        if (jump_drop >= 8.0 && next.used_gb <= 12.0) || (gap_min > 45.0 && jump_drop >= 6.0) {
            break;
        }
        start_idx = i - 1;
        i -= 1;
    }
    if sorted[start_idx].dt < cutoff {
        &[]
    } else {
        &sorted[start_idx..]
    }
}

fn ols_slope_per_hour<F>(seg: &[TrendPt], pick: F) -> Option<f64>
where
    F: Fn(&TrendPt) -> Option<f64>,
{
    if seg.len() < 4 {
        return None;
    }
    let t0 = seg[0].dt;
    let pts: Vec<(f64, f64)> = seg
        .iter()
        .filter_map(|p| pick(p).map(|y| ((p.dt - t0).num_milliseconds() as f64 / 3_600_000.0, y)))
        .collect();
    if pts.len() < 4 {
        return None;
    }
    let span_h = pts.last()?.0 - pts.first()?.0;
    if span_h < 0.35 {
        return None;
    }
    let n = pts.len() as f64;
    let mx = pts.iter().map(|p| p.0).sum::<f64>() / n;
    let my = pts.iter().map(|p| p.1).sum::<f64>() / n;
    let (mut num, mut den) = (0.0, 0.0);
    for (x, y) in pts {
        let dx = x - mx;
        num += dx * (y - my);
        den += dx * dx;
    }
    if den <= 1e-6 {
        return Some(0.0);
    }
    Some(round_n(num / den, 3))
}

struct McThresholds {
    copy_warn_pct: f64,
    copy_min_ops: f64,
    soft_warn_pct: f64,
    sb_warn_gb: f64,
    sb_max_fz_gb: f64,
    sb_max_av_gb: f64,
    cm_pages_warn: f64,
    rep_thrash_lim: f64,
    cold_sb_min_gb: f64,
    commit_warn_pct: f64,
    creep_slope_lim: f64,
}

impl McThresholds {
    fn from_policy(pol: &Policy) -> Self {
        let m = &pol.runtime_monitoring;
        let t = &pol.thresholds;
        let or = |v: f64, def: f64| if v != 0.0 { v } else { def };
        Self {
            copy_warn_pct: or(m.copy_hit_warn_pct, 70.0),
            copy_min_ops: or(m.copy_active_min_ops_per_sec, 20.0),
            soft_warn_pct: or(m.soft_fault_warn_pct, 80.0),
            sb_warn_gb: or(m.standby_warn_gb, 4.0),
            sb_max_fz_gb: or(m.standby_squeeze_max_free_zero_gb, 2.0),
            sb_max_av_gb: or(m.standby_squeeze_max_avail_gb, 8.0),
            cm_pages_warn: or(m.cache_miss_pages_warn, 5000.0),
            rep_thrash_lim: or(m.repurpose_thrash_per_sec, 5000.0),
            cold_sb_min_gb: or(m.cold_media_standby_min_gb, 8.0),
            commit_warn_pct: or(t.m6_commit_warn_pct, 80.0),
            creep_slope_lim: or(m.mem_creep_warn_slope_gb_h, 0.4),
        }
    }
}

fn parse_trend_row(tr: &Value, cfg: &McThresholds) -> Option<TrendPt> {
    let dt = val_str(tr, "ts").and_then(|s| parse_utc_flex(&s))?;
    let row_used = val_f64(tr, "usedGb")?;
    let has_copy_active = tr.get("copyActive").is_some_and(|v| !v.is_null());
    let copy_act = if has_copy_active {
        val_bool(tr, "copyActive")
    } else {
        None
    };
    let c_hit = val_f64(tr, "copyHitDeltaPct").or_else(|| val_f64(tr, "copyHitPct"));
    let pin = val_f64(tr, "pagesInSec").unwrap_or(0.0);
    let c_ops = val_f64(tr, "copyOpsSec");
    let soft_h = val_f64(tr, "softHitPct");
    let rep_s = val_f64(tr, "repurposedSec");
    let row_free = val_f64(tr, "freeGb");
    let row_fz = val_f64(tr, "freeZeroGb");
    let row_sb = val_f64(tr, "standbyGb");
    let row_commit = val_f64(tr, "commitPct").unwrap_or(0.0);

    let is_cold_empty = row_sb.is_some_and(|sb| sb < cfg.sb_warn_gb)
        && (row_fz.is_some_and(|fz| fz >= cfg.sb_max_fz_gb)
            || row_free.is_some_and(|fr| fr >= cfg.sb_max_av_gb)
            || (row_fz.is_none() && row_free.is_none() && row_used < 12.0));
    let is_cold_no_pressure = row_free.is_some_and(|fr| fr >= 12.0)
        && row_commit < 55.0
        && row_fz.is_none_or(|fz| fz >= 6.0);
    let is_sb_squeezed = row_sb.is_some_and(|sb| sb < cfg.sb_warn_gb) && !is_cold_empty;
    let ample_standby = row_sb.is_some_and(|sb| sb >= cfg.cold_sb_min_gb)
        && row_free.is_none_or(|fr| fr >= cfg.cold_sb_min_gb)
        && row_commit < cfg.commit_warn_pct;

    let mut reg = val_str(tr, "regime").unwrap_or_default();
    if reg == "STANDBY_SQUEEZE" && is_cold_empty {
        reg.clear();
    } else if reg == "REPURPOSE_THRASH" && ample_standby && !is_sb_squeezed {
        reg = "WORKLOAD_ALLOC_BURST".to_owned();
    } else if reg == "HARD_FAULT_BURST"
        && ample_standby
        && rep_s.is_none_or(|r| r < cfg.rep_thrash_lim)
    {
        reg = "COLD_MEDIA_LOAD".to_owned();
    }
    if reg.is_empty() {
        reg = if pin >= cfg.cm_pages_warn
            && (is_sb_squeezed
                || row_commit >= cfg.commit_warn_pct
                || (!is_cold_no_pressure && !ample_standby && c_hit.is_some_and(|h| h <= 5.0)))
        {
            "HARD_FAULT_BURST"
        } else if is_sb_squeezed && pin >= 500.0 {
            "STANDBY_SQUEEZE"
        } else if pin >= cfg.cm_pages_warn && ample_standby {
            "COLD_MEDIA_LOAD"
        } else if c_hit.is_some_and(|h| h < cfg.copy_warn_pct) {
            "COLD_SCAN_LOW_HIT"
        } else if copy_act.is_none() && c_hit == Some(100.0) && pin < 100.0 {
            "IDLE_OR_LEGACY_WARM"
        } else {
            "HEALTHY_WARM"
        }
        .to_owned();
    }

    let likely_active_copy =
        copy_act.unwrap_or_else(|| c_hit.is_some_and(|h| h < 99.9) || pin >= 200.0);
    let high_ops_copy = copy_act == Some(true)
        && c_hit.is_some()
        && c_ops.is_none_or(|ops| ops >= cfg.copy_min_ops);

    Some(TrendPt {
        ts: dt.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        dt,
        day: dt.format("%Y-%m-%d").to_string(),
        hour_key: dt.format("%Y-%m-%dT%H").to_string(),
        hour_label: format!("{}h", dt.format("%H")),
        used_gb: row_used,
        commit_pct: row_commit,
        standby_gb: row_sb,
        is_cold_empty,
        is_sb_squeezed,
        free_zero_gb: row_fz,
        comp_mb: val_f64(tr, "compMb").unwrap_or(0.0),
        sys_cache_mb: val_f64(tr, "sysCacheMb"),
        pages_in_sec: pin,
        repurposed_sec: rep_s,
        copy_active: copy_act,
        likely_active_copy,
        high_ops_copy,
        copy_hit_pct: c_hit,
        copy_boot_pct: val_f64(tr, "copyBootPct"),
        soft_hit_pct: soft_h,
        soft_boot_pct: val_f64(tr, "softBootPct"),
        regime: reg,
        top3: val_str_arr(tr, "top3"),
        top_fam3: val_str_arr(tr, "topFam3"),
    })
}

#[derive(Debug, Clone, Serialize)]
pub struct HourlyMcPoint {
    pub hour: String,
    pub label: String,
    pub samples: usize,
    #[serde(rename = "activeCopyCnt")]
    pub active_copy_cnt: usize,
    #[serde(rename = "avgCopyHitPct")]
    pub avg_copy_hit_pct: Option<f64>,
    #[serde(rename = "p10CopyHitPct")]
    pub p10_copy_hit_pct: Option<f64>,
    #[serde(rename = "avgSoftHitPct")]
    pub avg_soft_hit_pct: Option<f64>,
    #[serde(rename = "avgUsedGb")]
    pub avg_used_gb: f64,
    #[serde(rename = "maxUsedGb")]
    pub max_used_gb: f64,
    #[serde(rename = "avgCommitPct")]
    pub avg_commit_pct: f64,
    #[serde(rename = "avgStandbyGb")]
    pub avg_standby_gb: Option<f64>,
    #[serde(rename = "minStandbyGb")]
    pub min_standby_gb: Option<f64>,
    #[serde(rename = "minFreeZeroGb")]
    pub min_free_zero_gb: Option<f64>,
    #[serde(rename = "maxPagesInSec")]
    pub max_pages_in_sec: f64,
    #[serde(rename = "avgCompMb")]
    pub avg_comp_mb: f64,
    #[serde(rename = "spikeCnt")]
    pub spike_cnt: usize,
    #[serde(rename = "dominantRegime")]
    pub dominant_regime: String,
    #[serde(rename = "topDriver")]
    pub top_driver: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct DailyMcPoint {
    pub day: String,
    pub samples: usize,
    #[serde(rename = "trendSamples")]
    pub trend_samples: usize,
    #[serde(rename = "activeCopyCnt")]
    pub active_copy_cnt: usize,
    #[serde(rename = "avgCopyHitPct")]
    pub avg_copy_hit_pct: Option<f64>,
    #[serde(rename = "avgSoftHitPct")]
    pub avg_soft_hit_pct: Option<f64>,
    #[serde(rename = "lowHitCnt")]
    pub low_hit_cnt: usize,
    #[serde(rename = "hardFaultCnt")]
    pub hard_fault_cnt: usize,
    #[serde(rename = "avgUsedGb")]
    pub avg_used_gb: f64,
    #[serde(rename = "maxUsedGb")]
    pub max_used_gb: f64,
    #[serde(rename = "avgCommitPct")]
    pub avg_commit_pct: f64,
    #[serde(rename = "minStandbyGb")]
    pub min_standby_gb: Option<f64>,
    #[serde(rename = "maxPagesInSec")]
    pub max_pages_in_sec: f64,
    #[serde(rename = "coreBootGb")]
    pub core_boot_gb: Option<f64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct McDriver {
    pub family: String,
    #[serde(rename = "trendHits")]
    pub trend_hits: usize,
    #[serde(rename = "spikeHits")]
    pub spike_hits: usize,
    #[serde(rename = "lowHitHits")]
    pub low_hit_hits: usize,
    #[serde(rename = "avgPrivMb")]
    pub avg_priv_mb: f64,
    #[serde(rename = "maxPrivMb")]
    pub max_priv_mb: f64,
    #[serde(rename = "presencePct")]
    pub presence_pct: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct McSpikeRecord {
    pub ts: String,
    #[serde(skip_serializing)]
    pub dt: DateTime<Utc>,
    pub day: String,
    #[serde(rename = "hourKey")]
    pub hour_key: String,
    pub source: String,
    pub triggers: Vec<String>,
    #[serde(rename = "usedGb")]
    pub used_gb: f64,
    #[serde(rename = "commitPct")]
    pub commit_pct: f64,
    #[serde(rename = "standbyGb")]
    pub standby_gb: Option<f64>,
    #[serde(rename = "freeGb")]
    pub free_gb: Option<f64>,
    #[serde(rename = "pagesInSec")]
    pub pages_in_sec: Option<f64>,
    #[serde(rename = "copyHitPct")]
    pub copy_hit_pct: Option<f64>,
    #[serde(rename = "softHitPct")]
    pub soft_hit_pct: Option<f64>,
    #[serde(rename = "repurposedSec")]
    pub repurposed_sec: Option<f64>,
    pub regime: String,
    #[serde(rename = "isBenignCold")]
    pub is_benign_cold: bool,
    #[serde(rename = "topProcs")]
    pub top_procs: String,
    #[serde(rename = "topIo")]
    pub top_io: String,
    #[serde(rename = "topRaw")]
    pub top_raw: Vec<Value>,
}

#[derive(Debug, Clone, Serialize)]
pub struct McBootBaseline {
    #[serde(rename = "bootTimeUtc")]
    pub boot_time_utc: String,
    #[serde(rename = "coreBootPrivGb")]
    pub core_boot_priv_gb: f64,
    #[serde(rename = "earlyAppPrivGb")]
    pub early_app_priv_gb: f64,
    #[serde(rename = "usedGb")]
    pub used_gb: f64,
    #[serde(rename = "compressedMb")]
    pub compressed_mb: f64,
    #[serde(rename = "pagefilePeakMb")]
    pub pagefile_peak_mb: i64,
    #[serde(rename = "sysMainState")]
    pub sys_main_state: String,
    #[serde(rename = "hiberbootEnabled")]
    pub hiberboot_enabled: Option<i64>,
    #[serde(rename = "coreTop")]
    pub core_top: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct McInsight {
    pub code: String,
    pub sev: String,
    pub msg: String,
    pub cmd: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct McNextAction {
    pub code: String,
    pub sev: String,
    pub cmd: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct McSummary {
    #[serde(rename = "totalTrendSamples")]
    pub total_trend_samples: usize,
    #[serde(rename = "windowSamples")]
    pub window_samples: usize,
    #[serde(rename = "activeCopySamples")]
    pub active_copy_samples: usize,
    #[serde(rename = "idleCopySamples")]
    pub idle_copy_samples: usize,
    #[serde(rename = "lowOpsFilteredSamples")]
    pub low_ops_filtered_samples: usize,
    #[serde(rename = "activeHitBasis")]
    pub active_hit_basis: String,
    #[serde(rename = "avgActiveCopyHitPct")]
    pub avg_active_copy_hit_pct: Option<f64>,
    #[serde(rename = "p10ActiveCopyHitPct")]
    pub p10_active_copy_hit_pct: Option<f64>,
    #[serde(rename = "minActiveCopyHitPct")]
    pub min_active_copy_hit_pct: Option<f64>,
    #[serde(rename = "lowCopyHitCount")]
    pub low_copy_hit_count: usize,
    #[serde(rename = "latestBootCopyHitPct")]
    pub latest_boot_copy_hit_pct: Option<f64>,
    #[serde(rename = "softSamples")]
    pub soft_samples: usize,
    #[serde(rename = "avgSoftFaultHitPct")]
    pub avg_soft_fault_hit_pct: Option<f64>,
    #[serde(rename = "p10SoftFaultHitPct")]
    pub p10_soft_fault_hit_pct: Option<f64>,
    #[serde(rename = "latestBootSoftHitPct")]
    pub latest_boot_soft_hit_pct: Option<f64>,
    #[serde(rename = "avgUsedGb")]
    pub avg_used_gb: Option<f64>,
    #[serde(rename = "maxUsedGb")]
    pub max_used_gb: Option<f64>,
    #[serde(rename = "latestUsedGb")]
    pub latest_used_gb: Option<f64>,
    #[serde(rename = "avgCommitPct")]
    pub avg_commit_pct: Option<f64>,
    #[serde(rename = "maxCommitPct")]
    pub max_commit_pct: Option<f64>,
    #[serde(rename = "latestCommitPct")]
    pub latest_commit_pct: Option<f64>,
    #[serde(rename = "avgStandbyGb")]
    pub avg_standby_gb: Option<f64>,
    #[serde(rename = "minStandbyGb")]
    pub min_standby_gb: Option<f64>,
    #[serde(rename = "latestStandbyGb")]
    pub latest_standby_gb: Option<f64>,
    #[serde(rename = "minFreeZeroGb")]
    pub min_free_zero_gb: Option<f64>,
    #[serde(rename = "avgSysCacheMb")]
    pub avg_sys_cache_mb: Option<f64>,
    #[serde(rename = "avgCompMb")]
    pub avg_comp_mb: f64,
    #[serde(rename = "avgPagesInSec")]
    pub avg_pages_in_sec: f64,
    #[serde(rename = "maxPagesInSec")]
    pub max_pages_in_sec: f64,
    #[serde(rename = "maxPagesInSec2h")]
    pub max_pages_in_sec_2h: Option<f64>,
    #[serde(rename = "minStandbyGb2h")]
    pub min_standby_gb_2h: Option<f64>,
    #[serde(rename = "hardFaultCount")]
    pub hard_fault_count: usize,
    #[serde(rename = "standbySqueezeCount")]
    pub standby_squeeze_count: usize,
    #[serde(rename = "coldBootStandbyPoints")]
    pub cold_boot_standby_points: usize,
    #[serde(rename = "maxRepurposedSec")]
    pub max_repurposed_sec: Option<f64>,
    #[serde(rename = "cacheMissSpikes24h")]
    pub cache_miss_spikes_24h: usize,
    #[serde(rename = "memSpikes24h")]
    pub mem_spikes_24h: usize,
    #[serde(rename = "recent2hCacheMiss")]
    pub recent_2h_cache_miss: usize,
    #[serde(rename = "recent2hThrash")]
    pub recent_2h_thrash: usize,
    #[serde(rename = "latestRegime")]
    pub latest_regime: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct McSlopes {
    #[serde(rename = "usedSlope2hGbH")]
    pub used_slope_2h_gb_h: Option<f64>,
    #[serde(rename = "usedSlope6hGbH")]
    pub used_slope_6h_gb_h: Option<f64>,
    #[serde(rename = "commitSlope2hPctH")]
    pub commit_slope_2h_pct_h: Option<f64>,
    #[serde(rename = "commitSlope6hPctH")]
    pub commit_slope_6h_pct_h: Option<f64>,
    #[serde(rename = "standbySlope2hGbH")]
    pub standby_slope_2h_gb_h: Option<f64>,
    #[serde(rename = "standbySlope6hGbH")]
    pub standby_slope_6h_gb_h: Option<f64>,
    #[serde(rename = "hoursToCommit80")]
    pub hours_to_commit_80: Option<f64>,
    #[serde(rename = "hoursToStandby4Gb")]
    pub hours_to_standby_4gb: Option<f64>,
}

#[derive(Debug, Clone, Serialize)]
pub struct MemCacheAnalytics {
    #[serde(rename = "schemaVersion")]
    pub schema_version: String,
    #[serde(rename = "generatedAt")]
    pub generated_at: String,
    pub contract: String,
    #[serde(rename = "windowHours")]
    pub window_hours: i64,
    pub verdict: String,
    pub healthy: bool,
    pub summary: McSummary,
    pub slopes: McSlopes,
    #[serde(rename = "hourlySeries")]
    pub hourly_series: Vec<HourlyMcPoint>,
    #[serde(rename = "dailySeries")]
    pub daily_series: Vec<DailyMcPoint>,
    #[serde(rename = "topDrivers")]
    pub top_drivers: Vec<McDriver>,
    #[serde(rename = "recentSpikes")]
    pub recent_spikes: Vec<McSpikeRecord>,
    #[serde(rename = "bootBaseline")]
    pub boot_baseline: Vec<McBootBaseline>,
    pub insights: Vec<McInsight>,
    #[serde(rename = "nextActions")]
    pub next_actions: Vec<McNextAction>,
}

fn avg_opt(vals: &[f64], digits: i32) -> Option<f64> {
    if vals.is_empty() {
        None
    } else {
        Some(round_n(
            vals.iter().sum::<f64>() / vals.len() as f64,
            digits,
        ))
    }
}

fn min_opt(vals: &[f64], digits: i32) -> Option<f64> {
    vals.iter()
        .copied()
        .reduce(f64::min)
        .map(|v| round_n(v, digits))
}

fn max_opt(vals: &[f64], digits: i32) -> Option<f64> {
    vals.iter()
        .copied()
        .reduce(f64::max)
        .map(|v| round_n(v, digits))
}

/// Analyze OS memory, CopyRead/SoftFault cache curves & continuous-boot OLS slopes (`Get-MaintMemCacheAnalytics`).
pub fn get_maint_mem_cache_analytics(
    out_dir: &Path,
    main_dir: &Path,
    hours: i64,
    recent_spikes_limit: usize,
    live_sample: Option<&Value>,
) -> Result<MemCacheAnalytics> {
    let rep_dir = out_dir.join("reports");
    let log_dir = out_dir.join("logs");
    let pol = Policy::load_from_main_dir(main_dir).unwrap_or_default();
    let cfg = McThresholds::from_policy(&pol);

    let now_utc = Utc::now();
    let eff_hours = if hours <= 0 { 168 } else { hours };
    let cutoff_utc = now_utc - Duration::hours(eff_hours);

    let raw_trend = read_jsonl_safe(&rep_dir.join("runtime-trend.jsonl"));
    let raw_hist = read_jsonl_safe(&rep_dir.join("history-metrics.jsonl"));
    let raw_spike = read_jsonl_safe(&log_dir.join("resource-spikes.jsonl"));
    let raw_boot = read_jsonl_safe(&log_dir.join("boot-snapshots.jsonl"));

    let elev_snap: Option<Value> =
        std::fs::read_to_string(rep_dir.join("elevated-system-snapshot.json"))
            .ok()
            .and_then(|s| serde_json::from_str(s.strip_prefix('\u{FEFF}').unwrap_or(&s)).ok());

    let mut all_trend: Vec<TrendPt> = raw_trend
        .iter()
        .filter_map(|tr| parse_trend_row(tr, &cfg))
        .collect();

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

    all_trend.sort_by(|a, b| a.ts.cmp(&b.ts));
    let mut win_trend: Vec<&TrendPt> = all_trend.iter().filter(|p| p.dt >= cutoff_utc).collect();
    if win_trend.is_empty() && !all_trend.is_empty() {
        win_trend = all_trend.iter().collect();
    }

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
                let fnm = val_str(r, "family")
                    .filter(|s| !s.is_empty())
                    .or_else(|| val_str(r, "name"))
                    .unwrap_or_default();
                let pm = val_f64(r, "privMb").unwrap_or(0.0).round() as i64;
                format!("{fnm}({pm}M)")
            })
            .collect();
        let s_hit = val_f64(mem, "copyHitDeltaPct").or_else(|| val_f64(mem, "copyHitPct"));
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

    // Window KPIs
    let exact_active_pts: Vec<&TrendPt> = win_trend
        .iter()
        .copied()
        .filter(|p| p.copy_active == Some(true) && p.copy_hit_pct.is_some())
        .collect();
    let high_ops_pts: Vec<&TrendPt> = win_trend
        .iter()
        .copied()
        .filter(|p| p.high_ops_copy)
        .collect();
    let low_ops_filtered_cnt = exact_active_pts.iter().filter(|p| !p.high_ops_copy).count();
    let active_basis = if high_ops_pts.len() >= 3 {
        "ops_gated_delta"
    } else if exact_active_pts.len() >= 3 {
        "exact_delta"
    } else {
        "mixed_legacy"
    };
    let active_copy_pts: Vec<&TrendPt> = if high_ops_pts.len() >= 3 {
        high_ops_pts
    } else if exact_active_pts.len() >= 3 {
        exact_active_pts
    } else {
        win_trend
            .iter()
            .copied()
            .filter(|p| p.likely_active_copy && p.copy_hit_pct.is_some())
            .collect()
    };

    let active_hits: Vec<f64> = active_copy_pts
        .iter()
        .filter_map(|p| p.copy_hit_pct)
        .collect();
    let soft_hits: Vec<f64> = win_trend.iter().filter_map(|p| p.soft_hit_pct).collect();
    let used_vals: Vec<f64> = win_trend.iter().map(|p| p.used_gb).collect();
    let commit_vals: Vec<f64> = win_trend.iter().map(|p| p.commit_pct).collect();
    let sb_vals: Vec<f64> = win_trend.iter().filter_map(|p| p.standby_gb).collect();
    let sb_real_vals: Vec<f64> = win_trend
        .iter()
        .filter(|p| !p.is_cold_empty)
        .filter_map(|p| p.standby_gb)
        .collect();
    let cold_boot_sb_cnt = win_trend.iter().filter(|p| p.is_cold_empty).count();
    let fz_vals: Vec<f64> = win_trend.iter().filter_map(|p| p.free_zero_gb).collect();
    let pin_vals: Vec<f64> = win_trend.iter().map(|p| p.pages_in_sec).collect();
    let comp_vals: Vec<f64> = win_trend.iter().map(|p| p.comp_mb).collect();
    let sys_cache_vals: Vec<f64> = win_trend.iter().filter_map(|p| p.sys_cache_mb).collect();
    let rep_vals: Vec<f64> = win_trend.iter().filter_map(|p| p.repurposed_sec).collect();

    let avg_active_copy_hit = avg_opt(&active_hits, 1);
    let p10_copy_hit = quantile(&active_hits, 0.10);
    let min_copy_hit = min_opt(&active_hits, 1);
    let low_copy_hit_cnt = active_hits
        .iter()
        .filter(|&&v| v < cfg.copy_warn_pct)
        .count();
    let avg_soft_hit = avg_opt(&soft_hits, 1);
    let p10_soft_hit = quantile(&soft_hits, 0.10);
    let avg_used_gb = avg_opt(&used_vals, 2);
    let max_used_gb = max_opt(&used_vals, 2);
    let avg_commit_pct = avg_opt(&commit_vals, 1);
    let max_commit_pct = max_opt(&commit_vals, 1);
    let avg_standby_gb = avg_opt(&sb_vals, 2);
    let min_standby_gb = min_opt(&sb_real_vals, 2).or_else(|| min_opt(&sb_vals, 2));
    let min_fz_gb = min_opt(&fz_vals, 2);
    let max_pages_in = max_opt(&pin_vals, 1).unwrap_or(0.0);
    let avg_pages_in = avg_opt(&pin_vals, 1).unwrap_or(0.0);
    let hard_fault_cnt = win_trend
        .iter()
        .filter(|p| p.pages_in_sec >= cfg.cm_pages_warn)
        .count();
    let sb_squeeze_cnt = win_trend.iter().filter(|p| p.is_sb_squeezed).count();
    let avg_comp_mb = avg_opt(&comp_vals, 1).unwrap_or(0.0);
    let avg_sys_cache = avg_opt(&sys_cache_vals, 1);
    let max_rep_sec = max_opt(&rep_vals, 1);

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

    // Top drivers
    struct DrvAcc {
        family: String,
        trend_hits: usize,
        spike_hits: usize,
        low_hit_hits: usize,
        sum_mb: f64,
        max_mb: f64,
    }
    let mut drv_acc: HashMap<String, DrvAcc> = HashMap::new();
    for pt in &win_trend {
        let mut row_fam_sum: HashMap<String, f64> = HashMap::new();
        for tok in &pt.top3 {
            if let Some((head, mb_s)) = tok.rsplit_once(':') {
                if let Some((fam, _)) = head.split_once('#') {
                    if let Ok(mv) = mb_s.trim_end_matches('M').parse::<f64>() {
                        *row_fam_sum.entry(fam.to_owned()).or_insert(0.0) += mv;
                    }
                }
            }
        }
        for ftok in &pt.top_fam3 {
            if let Some((fam, mb_s)) = ftok.split_once(':') {
                if !fam.contains('#') {
                    if let Ok(mv) = mb_s.trim_end_matches('M').parse::<f64>() {
                        let e = row_fam_sum.entry(fam.to_owned()).or_insert(0.0);
                        if mv > *e {
                            *e = mv;
                        }
                    }
                }
            }
        }
        let active_low = (pt.high_ops_copy || (pt.copy_active.is_none() && pt.likely_active_copy))
            && pt.copy_hit_pct.is_some_and(|h| h < cfg.copy_warn_pct);
        for (fk, val_mb) in row_fam_sum {
            let da = drv_acc.entry(fk.clone()).or_insert_with(|| DrvAcc {
                family: fk,
                trend_hits: 0,
                spike_hits: 0,
                low_hit_hits: 0,
                sum_mb: 0.0,
                max_mb: 0.0,
            });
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
    for sp in &win_spikes {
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
    for sp in &win_spikes {
        *spike_by_hour.entry(sp.hour_key.clone()).or_insert(0) += 1;
    }
    let mut hourly_map: BTreeMap<String, Vec<&TrendPt>> = BTreeMap::new();
    for pt in &win_trend {
        hourly_map.entry(pt.hour_key.clone()).or_default().push(pt);
    }
    let hourly_keys: Vec<String> = hourly_map.keys().cloned().collect();
    let skip_h = hourly_keys.len().saturating_sub(24);
    let mut hourly_series = Vec::new();
    for hk in hourly_keys.into_iter().skip(skip_h) {
        let grp = &hourly_map[&hk];
        let high_ops_h: Vec<f64> = grp
            .iter()
            .filter(|p| p.high_ops_copy)
            .filter_map(|p| p.copy_hit_pct)
            .collect();
        let exact_act_h: Vec<f64> = grp
            .iter()
            .filter(|p| {
                (p.copy_active == Some(true) || (p.copy_active.is_none() && p.likely_active_copy))
                    && p.copy_hit_pct.is_some()
            })
            .filter_map(|p| p.copy_hit_pct)
            .collect();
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
        let all_h: Vec<f64> = grp.iter().filter_map(|p| p.copy_hit_pct).collect();
        let h_copy_avg = avg_opt(act_h, 1).or_else(|| avg_opt(&all_h, 1));
        let h_copy_p10 = if !act_h.is_empty() {
            quantile(act_h, 0.10)
        } else {
            h_copy_avg
        };
        let h_soft: Vec<f64> = grp.iter().filter_map(|p| p.soft_hit_pct).collect();
        let h_sb: Vec<f64> = grp.iter().filter_map(|p| p.standby_gb).collect();
        let h_sb_real: Vec<f64> = grp
            .iter()
            .filter(|p| !p.is_cold_empty)
            .filter_map(|p| p.standby_gb)
            .collect();
        let h_fz: Vec<f64> = grp.iter().filter_map(|p| p.free_zero_gb).collect();
        let h_u: Vec<f64> = grp.iter().map(|p| p.used_gb).collect();
        let h_c: Vec<f64> = grp.iter().map(|p| p.commit_pct).collect();
        let h_pin: Vec<f64> = grp.iter().map(|p| p.pages_in_sec).collect();
        let h_comp: Vec<f64> = grp.iter().map(|p| p.comp_mb).collect();

        let mut reg_cnts: HashMap<&str, usize> = HashMap::new();
        let mut drv_cnts: HashMap<&str, usize> = HashMap::new();
        for p in grp {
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
            avg_soft_hit_pct: avg_opt(&h_soft, 1),
            avg_used_gb: avg_opt(&h_u, 2).unwrap_or(0.0),
            max_used_gb: max_opt(&h_u, 2).unwrap_or(0.0),
            avg_commit_pct: avg_opt(&h_c, 1).unwrap_or(0.0),
            avg_standby_gb: avg_opt(&h_sb, 2),
            min_standby_gb: min_opt(&h_sb_real, 2).or_else(|| min_opt(&h_sb, 2)),
            min_free_zero_gb: min_opt(&h_fz, 2),
            max_pages_in_sec: max_opt(&h_pin, 1).unwrap_or(0.0),
            avg_comp_mb: avg_opt(&h_comp, 0).unwrap_or(0.0),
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
    for pt in &all_trend {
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
    for hm in &raw_hist {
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
            }
        })
        .collect();

    // Insights & verdict
    let recent_2h_pts: Vec<&TrendPt> = all_trend
        .iter()
        .filter(|p| (now_utc - p.dt).num_seconds() <= 7200)
        .collect();
    let max_pages_in_2h = recent_2h_pts
        .iter()
        .map(|p| p.pages_in_sec)
        .reduce(f64::max)
        .map(|v| round_n(v, 1));
    let mut r2h_sb: Vec<f64> = recent_2h_pts
        .iter()
        .filter(|p| !p.is_cold_empty)
        .filter_map(|p| p.standby_gb)
        .collect();
    if r2h_sb.is_empty() {
        r2h_sb = recent_2h_pts.iter().filter_map(|p| p.standby_gb).collect();
    }
    let min_standby_2h = min_opt(&r2h_sb, 2);
    let recent_2h_cache_miss = cache_miss_win
        .iter()
        .filter(|s| (now_utc - s.dt).num_seconds() <= 7200)
        .count();
    let thrash_in_2h = recent_2h_pts
        .iter()
        .filter(|p| {
            matches!(
                p.regime.as_str(),
                "HARD_FAULT_BURST" | "STANDBY_SQUEEZE" | "REPURPOSE_THRASH"
            )
        })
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
            msg: "Windows 内存压缩 (MMAgent MemoryCompression) 当前关闭，高负载时易放大硬换页".to_owned(),
            cmd: r"pwsh -NoProfile -File C:\Maintenance\actions\Invoke-ElevatedBatch.ps1 -TuneMemoryAgent".to_owned(),
        });
    }
    let pin2h_disp = max_pages_in_2h.map_or_else(|| "n/a".to_owned(), |v| format!("{v}/s"));
    let sb2h_disp = min_standby_2h.map_or_else(|| "n/a".to_owned(), |v| format!("{v}GB"));
    if recent_2h_cache_miss >= 2 || thrash_in_2h >= 2 {
        insights.push(McInsight {
            code: "MC-CACHE-THRASH".to_owned(),
            sev: "S2_MEDIUM".to_owned(),
            msg: format!("近2h检测到多次硬缺页/缓存抖动 (2h CACHE_MISS={recent_2h_cache_miss}次, Thrash窗口={thrash_in_2h}次, 2h峰值PagesIn={pin2h_disp}, 2h Standby最低={sb2h_disp}; 24h峰值={max_pages_in}/s)"),
            cmd: r"pwsh -NoProfile -File C:\Maintenance\actions\Invoke-RuntimeGovernor.ps1 -AgentSummary".to_owned(),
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
                cmd: r"pwsh -NoProfile -File C:\Maintenance\actions\Invoke-MemCacheReport.ps1 -AgentSummary".to_owned(),
            });
        }
    }
    if let Some(avg_s) = avg_soft_hit {
        if avg_s < cfg.soft_warn_pct {
            insights.push(McInsight {
                code: "MC-LOW-SOFTHIT".to_owned(),
                sev: "S2_MEDIUM".to_owned(),
                msg: format!("Standby/Modified 物理页软命中率偏低 (均值={avg_s}% < {}%), 硬读盘比例升高", cfg.soft_warn_pct),
                cmd: r"pwsh -NoProfile -File C:\Maintenance\Invoke-Audit.ps1 -Scope Quick -NoWsl -AgentSummary".to_owned(),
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
            cmd: r"pwsh -NoProfile -File C:\Maintenance\actions\Invoke-RuntimeGovernor.ps1 -AgentSummary".to_owned(),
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
            cmd: r"pwsh -NoProfile -File C:\Maintenance\Invoke-Audit.ps1 -Scope Quick -NoWsl -AgentSummary".to_owned(),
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
            active_copy_samples: active_copy_pts.len(),
            idle_copy_samples: win_trend.len().saturating_sub(active_copy_pts.len()),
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
            latest_regime: latest_pt.map_or_else(|| "UNKNOWN".to_owned(), |p| p.regime.clone()),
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

pub struct BuiltMemCacheReport {
    pub analytics: MemCacheAnalytics,
    pub json_path: PathBuf,
    pub md_path: PathBuf,
}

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
    let rep_dir = out_dir.join("reports");
    if !rep_dir.exists() {
        std::fs::create_dir_all(&rep_dir)?;
    }
    let json_path = rep_dir.join("mem-cache-trend-latest.json");
    let md_path = rep_dir.join("mem-cache-trend-latest.md");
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
        "- **机读契约与产物**：紧凑 CLI 入口 `pwsh -NoProfile -File C:\\Maintenance\\actions\\Invoke-MemCacheReport.ps1 -AgentSummary` ｜ JSON `{}` ｜ 原始流 `{}\\runtime-trend.jsonl`",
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
    let trend_p = out_dir.join("reports").join("runtime-trend.jsonl");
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
