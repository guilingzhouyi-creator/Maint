use super::types::{McThresholds, TrendPt, TrendSaveResult};
use crate::shared::{val_bool, val_f64, val_str, val_str_arr};
use chrono::{DateTime, Duration, NaiveDate, Utc};
use maint_core::error::Result;
use maint_core::logging::parse_utc_datetime as parse_utc_flex;
use maint_core::math::round_n;
use maint_core::store::RollingStore;
use maint_core::sync::path_mutex_name;
use maint_win32::sync::with_named_mutex;
use serde::{Deserialize, Deserializer};
use serde_json::Value;
use std::fs::File;
use std::path::Path;

pub(super) fn read_jsonl_safe(path: &Path) -> Vec<Value> {
    RollingStore::<Value>::new(path, 0).read_all()
}

fn de_flex_opt_f64<'de, D>(deserializer: D) -> std::result::Result<Option<f64>, D::Error>
where
    D: Deserializer<'de>,
{
    struct FlexOptF64Visitor;
    impl<'de> serde::de::Visitor<'de> for FlexOptF64Visitor {
        type Value = Option<f64>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("an optional float or numeric string")
        }
        fn visit_none<E: serde::de::Error>(self) -> std::result::Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_unit<E: serde::de::Error>(self) -> std::result::Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_some<D2: Deserializer<'de>>(
            self,
            d: D2,
        ) -> std::result::Result<Self::Value, D2::Error> {
            d.deserialize_any(self)
        }
        fn visit_f64<E: serde::de::Error>(self, v: f64) -> std::result::Result<Self::Value, E> {
            Ok(Some(v))
        }
        fn visit_i64<E: serde::de::Error>(self, v: i64) -> std::result::Result<Self::Value, E> {
            Ok(Some(v as f64))
        }
        fn visit_u64<E: serde::de::Error>(self, v: u64) -> std::result::Result<Self::Value, E> {
            Ok(Some(v as f64))
        }
        fn visit_str<E: serde::de::Error>(self, s: &str) -> std::result::Result<Self::Value, E> {
            Ok(s.trim().parse::<f64>().ok())
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> std::result::Result<Self::Value, A::Error> {
            while seq.next_element::<serde::de::IgnoredAny>()?.is_some() {}
            Ok(None)
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(
            self,
            mut map: A,
        ) -> std::result::Result<Self::Value, A::Error> {
            while map
                .next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?
                .is_some()
            {}
            Ok(None)
        }
    }
    deserializer.deserialize_option(FlexOptF64Visitor)
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawTrendLine<'a> {
    #[serde(borrow, default)]
    ts: Option<std::borrow::Cow<'a, str>>,
    #[serde(default, deserialize_with = "de_flex_opt_f64")]
    used_gb: Option<f64>,
    #[serde(default)]
    copy_active: Option<bool>,
    #[serde(default, deserialize_with = "de_flex_opt_f64")]
    copy_hit_delta_pct: Option<f64>,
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
    regime: Option<std::borrow::Cow<'a, str>>,
    #[serde(borrow, default)]
    top3: Option<Vec<std::borrow::Cow<'a, str>>>,
    #[serde(borrow, default)]
    top_fam3: Option<Vec<std::borrow::Cow<'a, str>>>,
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

#[inline]
fn extract_inline_iso_ts(raw: &[u8]) -> Option<&str> {
    let key_idx = memchr::memmem::find(raw, br#""ts":"#)?;
    let rest = &raw[key_idx + 5..];
    let q1 = memchr::memchr(b'"', rest)?;
    let after_q1 = &rest[q1 + 1..];
    if after_q1.len() >= 21 && after_q1[20] == b'"' {
        return std::str::from_utf8(&after_q1[..20]).ok();
    }
    None
}

/// Stream-read and parse `runtime-trend.jsonl` with optional UTC cutoff pre-filter before full JSON deserialization.
#[must_use]
pub(crate) fn read_trend_pts_windowed(
    path: &Path,
    cfg: &McThresholds,
    cutoff_utc: Option<DateTime<Utc>>,
) -> Vec<TrendPt> {
    let Ok(f) = File::open(path) else {
        return Vec::new();
    };
    let cap_hint = f
        .metadata()
        .map_or(256, |m| (m.len() / 220).clamp(16, 4096) as usize);
    let mut out = Vec::with_capacity(cap_hint);
    let _ = maint_core::for_each_matching_line_memchr(f, b"\"usedGb\"", |_, raw| {
        if let Some(cutoff) = cutoff_utc {
            if let Some(ts_slice) = extract_inline_iso_ts(raw) {
                if let Some((dt, true)) = parse_iso_utc_z_fast(ts_slice) {
                    if dt < cutoff {
                        return;
                    }
                }
            }
        }
        if let Ok(parsed) = serde_json::from_slice::<RawTrendLine<'_>>(raw) {
            if let Some(pt) = build_trend_pt_from_raw(parsed, cfg) {
                if cutoff_utc.is_none_or(|c| pt.dt >= c) {
                    out.push(pt);
                }
            }
            return;
        }
        if let Ok(v) = serde_json::from_slice::<Value>(raw) {
            if let Some(pt) = parse_trend_row(&v, cfg) {
                if cutoff_utc.is_none_or(|c| pt.dt >= c) {
                    out.push(pt);
                }
            }
        }
    });
    out
}

/// Stream-read and parse `runtime-trend.jsonl` directly into typed `TrendPt` rows, prefiltering non-trend lines with SIMD `memchr::memmem`.
#[must_use]
pub(crate) fn read_trend_pts_fast(path: &Path, cfg: &McThresholds) -> Vec<TrendPt> {
    read_trend_pts_windowed(path, cfg, None)
}

struct TrendClassInput<'a> {
    used_gb: f64,
    commit_pct: f64,
    standby_gb: Option<f64>,
    free_gb: Option<f64>,
    free_zero_gb: Option<f64>,
    pages_in_sec: f64,
    repurposed_sec: Option<f64>,
    copy_active: Option<bool>,
    copy_hit_pct: Option<f64>,
    copy_ops_sec: Option<f64>,
    regime_raw: &'a str,
}

struct TrendClassification {
    is_cold_empty: bool,
    is_sb_squeezed: bool,
    regime: std::borrow::Cow<'static, str>,
    likely_active_copy: bool,
    high_ops_copy: bool,
}

fn classify_trend_pt(inp: &TrendClassInput<'_>, cfg: &McThresholds) -> TrendClassification {
    let is_cold_empty = inp.standby_gb.is_some_and(|sb| sb < cfg.sb_warn_gb)
        && (inp.free_zero_gb.is_some_and(|fz| fz >= cfg.sb_max_fz_gb)
            || inp.free_gb.is_some_and(|fr| fr >= cfg.sb_max_av_gb)
            || (inp.free_zero_gb.is_none() && inp.free_gb.is_none() && inp.used_gb < 12.0));
    let is_cold_no_pressure = inp.free_gb.is_some_and(|fr| fr >= 12.0)
        && inp.commit_pct < 55.0
        && inp.free_zero_gb.is_none_or(|fz| fz >= 6.0);
    let is_sb_squeezed = inp.standby_gb.is_some_and(|sb| sb < cfg.sb_warn_gb) && !is_cold_empty;
    let ample_standby = inp.standby_gb.is_some_and(|sb| sb >= cfg.cold_sb_min_gb)
        && inp.free_gb.is_none_or(|fr| fr >= cfg.cold_sb_min_gb)
        && inp.commit_pct < cfg.commit_warn_pct;

    let reg: std::borrow::Cow<'static, str> = match inp.regime_raw {
        "" => std::borrow::Cow::Borrowed(""),
        "STANDBY_SQUEEZE" if is_cold_empty => std::borrow::Cow::Borrowed(""),
        "STANDBY_SQUEEZE" => std::borrow::Cow::Borrowed("STANDBY_SQUEEZE"),
        "REPURPOSE_THRASH" if ample_standby && !is_sb_squeezed => {
            std::borrow::Cow::Borrowed("WORKLOAD_ALLOC_BURST")
        }
        "REPURPOSE_THRASH" => std::borrow::Cow::Borrowed("REPURPOSE_THRASH"),
        "HARD_FAULT_BURST"
            if ample_standby && inp.repurposed_sec.is_none_or(|r| r < cfg.rep_thrash_lim) =>
        {
            std::borrow::Cow::Borrowed("COLD_MEDIA_LOAD")
        }
        "HARD_FAULT_BURST" => std::borrow::Cow::Borrowed("HARD_FAULT_BURST"),
        "WORKLOAD_ALLOC_BURST" => std::borrow::Cow::Borrowed("WORKLOAD_ALLOC_BURST"),
        "COLD_MEDIA_LOAD" => std::borrow::Cow::Borrowed("COLD_MEDIA_LOAD"),
        "COLD_SCAN_LOW_HIT" => std::borrow::Cow::Borrowed("COLD_SCAN_LOW_HIT"),
        "IDLE_OR_WARM" => std::borrow::Cow::Borrowed("IDLE_OR_WARM"),
        "HEALTHY_WARM" => std::borrow::Cow::Borrowed("HEALTHY_WARM"),
        other => std::borrow::Cow::Owned(other.to_owned()),
    };
    let reg = if reg.is_empty() {
        std::borrow::Cow::Borrowed(
            if inp.pages_in_sec >= cfg.cm_pages_warn
                && (is_sb_squeezed
                    || inp.commit_pct >= cfg.commit_warn_pct
                    || (!is_cold_no_pressure
                        && !ample_standby
                        && inp.copy_hit_pct.is_some_and(|h| h <= 5.0)))
            {
                "HARD_FAULT_BURST"
            } else if is_sb_squeezed && inp.pages_in_sec >= 500.0 {
                "STANDBY_SQUEEZE"
            } else if inp.pages_in_sec >= cfg.cm_pages_warn && ample_standby {
                "COLD_MEDIA_LOAD"
            } else if inp.copy_hit_pct.is_some_and(|h| h < cfg.copy_warn_pct) {
                "COLD_SCAN_LOW_HIT"
            } else if inp.copy_active.is_none()
                && inp.copy_hit_pct == Some(100.0)
                && inp.pages_in_sec < 100.0
            {
                "IDLE_OR_WARM"
            } else {
                "HEALTHY_WARM"
            },
        )
    } else {
        reg
    };

    let likely_active_copy = inp
        .copy_active
        .unwrap_or_else(|| inp.copy_hit_pct.is_some_and(|h| h < 99.9) || inp.pages_in_sec >= 200.0);
    let high_ops_copy = inp.copy_active == Some(true)
        && inp.copy_hit_pct.is_some()
        && inp.copy_ops_sec.is_none_or(|ops| ops >= cfg.copy_min_ops);

    TrendClassification {
        is_cold_empty,
        is_sb_squeezed,
        regime: reg,
        likely_active_copy,
        high_ops_copy,
    }
}

fn build_trend_pt_from_raw(raw: RawTrendLine<'_>, cfg: &McThresholds) -> Option<TrendPt> {
    let ts_raw = raw.ts?;
    let (dt, exact_iso_z) = parse_iso_utc_z_fast(ts_raw.as_ref())?;
    let row_used = raw.used_gb?;
    let copy_act = raw.copy_active;
    let c_hit = raw.copy_hit_delta_pct;
    let pin = raw.pages_in_sec.unwrap_or(0.0);
    let c_ops = raw.copy_ops_sec;
    let soft_h = raw.soft_hit_pct;
    let rep_s = raw.repurposed_sec;
    let row_free = raw.free_gb;
    let row_fz = raw.free_zero_gb;
    let row_sb = raw.standby_gb;
    let row_commit = raw.commit_pct.unwrap_or(0.0);

    let cls = classify_trend_pt(
        &TrendClassInput {
            used_gb: row_used,
            commit_pct: row_commit,
            standby_gb: row_sb,
            free_gb: row_free,
            free_zero_gb: row_fz,
            pages_in_sec: pin,
            repurposed_sec: rep_s,
            copy_active: copy_act,
            copy_hit_pct: c_hit,
            copy_ops_sec: c_ops,
            regime_raw: raw.regime.as_deref().unwrap_or_default(),
        },
        cfg,
    );

    let (ts, day, hour_key, hour_label) = if exact_iso_z {
        let s = ts_raw.as_ref();
        (
            ts_raw.clone().into_owned(),
            s[..10].to_owned(),
            s[..13].to_owned(),
            format!("{}h", &s[11..13]),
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
        is_cold_empty: cls.is_cold_empty,
        is_sb_squeezed: cls.is_sb_squeezed,
        free_zero_gb: row_fz,
        comp_mb: raw.comp_mb.unwrap_or(0.0),
        sys_cache_mb: raw.sys_cache_mb,
        pages_in_sec: pin,
        repurposed_sec: rep_s,
        copy_active: copy_act,
        likely_active_copy: cls.likely_active_copy,
        high_ops_copy: cls.high_ops_copy,
        copy_hit_pct: c_hit,
        copy_boot_pct: raw.copy_boot_pct,
        soft_hit_pct: soft_h,
        soft_boot_pct: raw.soft_boot_pct,
        regime: cls.regime,
        top3: raw
            .top3
            .unwrap_or_default()
            .into_iter()
            .map(std::borrow::Cow::into_owned)
            .collect(),
        top_fam3: raw
            .top_fam3
            .unwrap_or_default()
            .into_iter()
            .map(std::borrow::Cow::into_owned)
            .collect(),
    })
}

/// Append or dedup-replace latest scheduled entry into `runtime-trend.jsonl`, keeping at most `max_rows` lines.
pub fn save_maint_runtime_trend_entry(
    trend_path: &Path,
    entry: &Value,
    max_rows: usize,
    min_scheduled_interval_sec: f64,
) -> Result<TrendSaveResult> {
    let slack = if max_rows >= 8 {
        (max_rows / 4).min(64)
    } else {
        0
    };
    let store =
        maint_core::RollingStore::<Value>::new(trend_path, max_rows).with_compaction_slack(slack);
    let mtx = path_mutex_name(&trend_path.to_string_lossy());
    with_named_mutex(&mtx, 2500, || {
        let new_reason = val_str(entry, "reason").unwrap_or_default();
        let new_dt = val_str(entry, "ts").and_then(|s| parse_utc_flex(&s));
        let (rows, deduped) = store.append_or_replace_last_capped(entry, |last_obj| {
            if min_scheduled_interval_sec <= 0.0 || new_reason != "scheduled" {
                return false;
            }
            let l_reason = val_str(last_obj, "reason").unwrap_or_default();
            if !l_reason.is_empty() && l_reason != "scheduled" {
                return false;
            }
            if let (Some(ndt), Some(ldt)) = (
                new_dt,
                val_str(last_obj, "ts").and_then(|s| parse_utc_flex(&s)),
            ) {
                let delta_s = (ndt - ldt).num_milliseconds() as f64 / 1000.0;
                delta_s >= 0.0 && delta_s < min_scheduled_interval_sec
            } else {
                false
            }
        })?;
        Ok(TrendSaveResult {
            saved: true,
            deduped,
            rows,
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
    let c_hit = val_f64(tr, "copyHitDeltaPct");
    let pin = val_f64(tr, "pagesInSec").unwrap_or(0.0);
    let c_ops = val_f64(tr, "copyOpsSec");
    let soft_h = val_f64(tr, "softHitPct");
    let rep_s = val_f64(tr, "repurposedSec");
    let row_free = val_f64(tr, "freeGb");
    let row_fz = val_f64(tr, "freeZeroGb");
    let row_sb = val_f64(tr, "standbyGb");
    let row_commit = val_f64(tr, "commitPct").unwrap_or(0.0);

    let raw_reg = val_str(tr, "regime").unwrap_or_default();
    let cls = classify_trend_pt(
        &TrendClassInput {
            used_gb: row_used,
            commit_pct: row_commit,
            standby_gb: row_sb,
            free_gb: row_free,
            free_zero_gb: row_fz,
            pages_in_sec: pin,
            repurposed_sec: rep_s,
            copy_active: copy_act,
            copy_hit_pct: c_hit,
            copy_ops_sec: c_ops,
            regime_raw: &raw_reg,
        },
        cfg,
    );

    Some(TrendPt {
        ts: dt.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        dt,
        day: dt.format("%Y-%m-%d").to_string(),
        hour_key: dt.format("%Y-%m-%dT%H").to_string(),
        hour_label: format!("{}h", dt.format("%H")),
        used_gb: row_used,
        commit_pct: row_commit,
        standby_gb: row_sb,
        is_cold_empty: cls.is_cold_empty,
        is_sb_squeezed: cls.is_sb_squeezed,
        free_zero_gb: row_fz,
        comp_mb: val_f64(tr, "compMb").unwrap_or(0.0),
        sys_cache_mb: val_f64(tr, "sysCacheMb"),
        pages_in_sec: pin,
        repurposed_sec: rep_s,
        copy_active: copy_act,
        likely_active_copy: cls.likely_active_copy,
        high_ops_copy: cls.high_ops_copy,
        copy_hit_pct: c_hit,
        copy_boot_pct: val_f64(tr, "copyBootPct"),
        soft_hit_pct: soft_h,
        soft_boot_pct: val_f64(tr, "softBootPct"),
        regime: cls.regime,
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
