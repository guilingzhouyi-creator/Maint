use super::types::{McThresholds, TrendPt, TrendSaveResult};
use crate::charts::{parse_utc_flex, round_n, val_bool, val_f64, val_str, val_str_arr};
use chrono::{DateTime, Duration, NaiveDate, Utc};
use maint_core::error::Result;
use maint_core::store::{write_capped_lines, RollingStore};
use maint_core::sync::{path_mutex_name, write_atomic_utf8};
use maint_win32::sync::with_named_mutex;
use serde::{Deserialize, Deserializer};
use serde_json::Value;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

pub(super) fn read_jsonl_safe(path: &Path) -> Vec<Value> {
    RollingStore::<Value>::new(path, 0).read_all()
}

fn de_flex_opt_f64<'de, D>(deserializer: D) -> std::result::Result<Option<f64>, D::Error>
where
    D: Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum NumOrStr<'a> {
        F(f64),
        Str(&'a str),
        Other(serde::de::IgnoredAny),
    }
    match Option::<NumOrStr<'_>>::deserialize(deserializer)? {
        Some(NumOrStr::F(v)) => Ok(Some(v)),
        Some(NumOrStr::Str(s)) => Ok(s.trim().parse::<f64>().ok()),
        _ => Ok(None),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawTrendLine<'a> {
    #[serde(borrow, default)]
    ts: Option<&'a str>,
    #[serde(default, deserialize_with = "de_flex_opt_f64")]
    used_gb: Option<f64>,
    #[serde(default)]
    copy_active: Option<bool>,
    #[serde(default, deserialize_with = "de_flex_opt_f64")]
    copy_hit_delta_pct: Option<f64>,
    #[serde(default, deserialize_with = "de_flex_opt_f64")]
    copy_hit_pct: Option<f64>,
    #[serde(default, deserialize_with = "de_flex_opt_f64")]
    pages_in_sec: Option<f64>,
    #[serde(default, deserialize_with = "de_flex_opt_f64")]
    copy_ops_sec: Option<f64>,
    #[serde(default, deserialize_with = "de_flex_opt_f64")]
    soft_hit_pct: Option<f64>,
    #[serde(default, deserialize_with = "de_flex_opt_f64")]
    repurposed_sec: Option<f64>,
    #[serde(default, deserialize_with = "de_flex_opt_f64")]
    free_gb: Option<f64>,
    #[serde(default, deserialize_with = "de_flex_opt_f64")]
    free_zero_gb: Option<f64>,
    #[serde(default, deserialize_with = "de_flex_opt_f64")]
    standby_gb: Option<f64>,
    #[serde(default, deserialize_with = "de_flex_opt_f64")]
    commit_pct: Option<f64>,
    #[serde(default, deserialize_with = "de_flex_opt_f64")]
    comp_mb: Option<f64>,
    #[serde(default, deserialize_with = "de_flex_opt_f64")]
    sys_cache_mb: Option<f64>,
    #[serde(default, deserialize_with = "de_flex_opt_f64")]
    copy_boot_pct: Option<f64>,
    #[serde(default, deserialize_with = "de_flex_opt_f64")]
    soft_boot_pct: Option<f64>,
    #[serde(borrow, default)]
    regime: Option<&'a str>,
    #[serde(default)]
    top3: Option<Vec<String>>,
    #[serde(default)]
    top_fam3: Option<Vec<String>>,
}

#[inline]
fn parse_2d(b: &[u8]) -> Option<u32> {
    let d0 = b[0].wrapping_sub(b'0');
    let d1 = b[1].wrapping_sub(b'0');
    (d0 < 10 && d1 < 10).then_some((d0 as u32) * 10 + (d1 as u32))
}

#[inline]
fn parse_4d(b: &[u8]) -> Option<i32> {
    let hi = parse_2d(&b[0..2])? as i32;
    let lo = parse_2d(&b[2..4])? as i32;
    Some(hi * 100 + lo)
}

#[inline]
fn parse_iso_utc_z_fast(raw: &str) -> Option<(DateTime<Utc>, bool)> {
    let b = raw.as_bytes();
    if b.len() == 20
        && b[4] == b'-'
        && b[7] == b'-'
        && b[10] == b'T'
        && b[13] == b':'
        && b[16] == b':'
        && b[19] == b'Z'
    {
        let yr = parse_4d(&b[0..4])?;
        let mo = parse_2d(&b[5..7])?;
        let dy = parse_2d(&b[8..10])?;
        let hr = parse_2d(&b[11..13])?;
        let mn = parse_2d(&b[14..16])?;
        let sc = parse_2d(&b[17..19])?;
        let nd = NaiveDate::from_ymd_opt(yr, mo, dy)?.and_hms_opt(hr, mn, sc)?;
        return Some((DateTime::<Utc>::from_naive_utc_and_offset(nd, Utc), true));
    }
    parse_utc_flex(raw).map(|dt| (dt, false))
}

/// Stream-read and parse `runtime-trend.jsonl` directly into typed `TrendPt` rows without building `Value` DOM trees.
#[must_use]
pub(super) fn read_trend_pts_fast(path: &Path, cfg: &McThresholds) -> Vec<TrendPt> {
    let Ok(f) = File::open(path) else {
        return Vec::new();
    };
    let cap_hint = f
        .metadata()
        .map_or(256, |m| (m.len() / 220).clamp(16, 4096) as usize);
    let mut out = Vec::with_capacity(cap_hint);
    let _ = maint_core::for_each_line_memchr(f, |_, raw| {
        if raw.is_empty() || raw.iter().all(u8::is_ascii_whitespace) {
            return;
        }
        if let Ok(parsed) = serde_json::from_slice::<RawTrendLine<'_>>(raw) {
            if let Some(pt) = build_trend_pt_from_raw(parsed, cfg) {
                out.push(pt);
            }
            return;
        }
        if let Ok(v) = serde_json::from_slice::<Value>(raw) {
            if let Some(pt) = parse_trend_row(&v, cfg) {
                out.push(pt);
            }
        }
    });
    out
}

fn build_trend_pt_from_raw(raw: RawTrendLine<'_>, cfg: &McThresholds) -> Option<TrendPt> {
    let ts_raw = raw.ts?;
    let (dt, exact_iso_z) = parse_iso_utc_z_fast(ts_raw)?;
    let row_used = raw.used_gb?;
    let copy_act = raw.copy_active;
    let c_hit = raw.copy_hit_delta_pct.or(raw.copy_hit_pct);
    let pin = raw.pages_in_sec.unwrap_or(0.0);
    let c_ops = raw.copy_ops_sec;
    let soft_h = raw.soft_hit_pct;
    let rep_s = raw.repurposed_sec;
    let row_free = raw.free_gb;
    let row_fz = raw.free_zero_gb;
    let row_sb = raw.standby_gb;
    let row_commit = raw.commit_pct.unwrap_or(0.0);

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

    let mut reg = raw.regime.unwrap_or_default().to_owned();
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

    let (ts, day, hour_key, hour_label) = if exact_iso_z {
        (
            ts_raw.to_owned(),
            ts_raw[..10].to_owned(),
            ts_raw[..13].to_owned(),
            format!("{}h", &ts_raw[11..13]),
        )
    } else {
        let formatted = dt.format("%Y-%m-%dT%H:%M:%SZ").to_string();
        let d = formatted[..10].to_owned();
        let hk = formatted[..13].to_owned();
        let hl = format!("{}h", &formatted[11..13]);
        (formatted, d, hk, hl)
    };

    Some(TrendPt {
        ts,
        dt,
        day,
        hour_key,
        hour_label,
        used_gb: row_used,
        commit_pct: row_commit,
        standby_gb: row_sb,
        is_cold_empty,
        is_sb_squeezed,
        free_zero_gb: row_fz,
        comp_mb: raw.comp_mb.unwrap_or(0.0),
        sys_cache_mb: raw.sys_cache_mb,
        pages_in_sec: pin,
        repurposed_sec: rep_s,
        copy_active: copy_act,
        likely_active_copy,
        high_ops_copy,
        copy_hit_pct: c_hit,
        copy_boot_pct: raw.copy_boot_pct,
        soft_hit_pct: soft_h,
        soft_boot_pct: raw.soft_boot_pct,
        regime: reg,
        top3: raw.top3.unwrap_or_default(),
        top_fam3: raw.top_fam3.unwrap_or_default(),
    })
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
                    let last_line = maint_core::sync::strip_utf8_bom(&tail_str)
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

        let trend_raw = std::fs::read_to_string(trend_path).unwrap_or_default();
        let mut rows: Vec<String> = maint_core::sync::strip_utf8_bom(&trend_raw)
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
        let kept = write_capped_lines(trend_path, &rows, max_rows)?;
        Ok(TrendSaveResult {
            saved: true,
            deduped,
            rows: kept,
        })
    })
}

pub(super) fn resolve_boot_segment(sorted: &[TrendPt], lookback_hours: i64) -> &[TrendPt] {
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

pub(super) fn ols_slope_per_hour<F>(seg: &[TrendPt], pick: F) -> Option<f64>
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

pub(super) fn parse_trend_row(tr: &Value, cfg: &McThresholds) -> Option<TrendPt> {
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

pub(super) fn avg_opt(vals: &[f64], digits: i32) -> Option<f64> {
    if vals.is_empty() {
        None
    } else {
        Some(round_n(
            vals.iter().sum::<f64>() / vals.len() as f64,
            digits,
        ))
    }
}

pub(super) fn min_opt(vals: &[f64], digits: i32) -> Option<f64> {
    vals.iter()
        .copied()
        .reduce(f64::min)
        .map(|v| round_n(v, digits))
}

pub(super) fn max_opt(vals: &[f64], digits: i32) -> Option<f64> {
    vals.iter()
        .copied()
        .reduce(f64::max)
        .map(|v| round_n(v, digits))
}
