#[cfg(feature = "memory-file-cache-report")]
use super::trend_classify::{TrendClassInput, classify_trend_pt};
#[cfg(feature = "memory-file-cache-report")]
use super::trend_io::intern_top3_tokens;
#[cfg(feature = "memory-file-cache-report")]
use super::trend_types::{
    DriverNameInterner, IsoHour13, McThresholds, OptF32, TrendFlags, TrendPt,
};
#[cfg(feature = "memory-file-cache-report")]
use crate::json_extract::{val_bool, val_f64, val_str, val_str_arr};
#[cfg(feature = "memory-file-cache-report")]
use maint_core::TimeDelta;
use maint_core::error::Result;
#[cfg(feature = "memory-file-cache-report")]
use maint_core::logging::parse_utc_datetime as parse_utc_flex;
#[cfg(feature = "memory-file-cache-report")]
use maint_core::math::round_n;
use serde_json::{Value, json};
use std::path::Path;

#[cfg(feature = "memory-file-cache-report")]
pub(super) fn resolve_boot_segment(sorted: &[TrendPt], lookback_hours: i64) -> &[TrendPt] {
    let Some(last) = sorted.last() else {
        return &[];
    };
    let cutoff = last.dt - TimeDelta::hours(lookback_hours);
    let mut start_idx = sorted.len() - 1;
    let mut i = sorted.len().saturating_sub(1);
    while i > 0 {
        let next = &sorted[i];
        let cur = &sorted[i - 1];
        if cur.dt < cutoff {
            break;
        }
        let gap_min = (next.dt - cur.dt).num_seconds() as f64 / 60.0;
        let jump_drop = cur.used_gib - next.used_gib;
        if (jump_drop >= 8.0 && next.used_gib <= 12.0) || (gap_min > 45.0 && jump_drop >= 6.0) {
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

#[cfg(feature = "memory-file-cache-report")]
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

#[cfg(feature = "memory-file-cache-report")]
pub(crate) fn parse_trend_row_with_interner(
    tr: &Value,
    cfg: &McThresholds,
    mut interner: Option<&mut DriverNameInterner>,
) -> Option<TrendPt> {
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
            used_gib: row_used,
            commit_pct: row_commit,
            standby_gib: row_sb,
            free_gib: row_free,
            free_zero_gib: row_fz,
            pages_in_sec: pin,
            repurposed_sec: rep_s,
            copy_active: copy_act,
            copy_hit_pct: c_hit,
            copy_ops_sec: c_ops,
            regime_raw: &raw_reg,
        },
        cfg,
    );
    let top3_vals = val_str_arr(tr, "top3");
    let top_fam3_vals = val_str_arr(tr, "topFam3");
    let (top3_ids, top3_mib, top3_len) = intern_top3_tokens(
        top3_vals.iter().map(String::as_str),
        interner.as_deref_mut(),
        false,
    );
    let (top_fam3_ids, top_fam3_mib, top_fam3_len) =
        intern_top3_tokens(top_fam3_vals.iter().map(String::as_str), interner, true);
    Some(TrendPt {
        regime: cls.regime,
        dt,
        used_gib: row_used as f32,
        commit_pct: row_commit as f32,
        comp_mib: val_f64(tr, "compMb").unwrap_or(0.0) as f32,
        pages_in_sec: pin as f32,
        standby_gib: OptF32::from_opt(row_sb),
        free_zero_gib: OptF32::from_opt(row_fz),
        sys_cache_mib: OptF32::from_opt(val_f64(tr, "sysCacheMb")),
        repurposed_sec: OptF32::from_opt(rep_s),
        copy_hit_pct: OptF32::from_opt(c_hit),
        copy_boot_pct: OptF32::from_opt(val_f64(tr, "copyBootPct")),
        soft_hit_pct: OptF32::from_opt(soft_h),
        soft_boot_pct: OptF32::from_opt(val_f64(tr, "softBootPct")),
        top3_mib,
        top_fam3_mib,
        top3_ids,
        top_fam3_ids,
        ts: IsoHour13::from_iso_z(&dt.to_iso_z()),
        top3_len,
        top_fam3_len,
        flags: TrendFlags::from_standby(cls.is_cold_empty, cls.is_sb_squeezed, copy_act)
            .with_copy_heuristics(cls.likely_active_copy, cls.high_ops_copy),
    })
}

/// Sample live OS memory & cache counters into a pure JSON snapshot (zero disk writes).
pub fn sample_live_memory_file_cache_value(main_dir: &Path, reason: &str) -> Result<Value> {
    let pol = maint_core::pool::global_policy_pool()
        .snapshot_for(main_dir)
        .map(|s| s.policy)
        .unwrap_or_default();
    let os_m = match maint_core::platform_ports()
        .host_telemetry
        .query_os_memory_quick()
    {
        maint_core::PortOutcome::Ok(m) => m,
        maint_core::PortOutcome::Err(e) => return Err(e),
        maint_core::PortOutcome::Unsupported(_) => maint_core::OsMemoryQuick::default(),
    };
    let (standby_squeezed, cache_regime) = maint_core::platform_dto::quick_mem_cache_regime(
        os_m.available_gb,
        &pol.runtime_monitoring,
    );
    Ok(json!({
        "ts": maint_core::now_iso_utc(),
        "reason": reason,
        "usedGb": os_m.used_gb,
        "freeGb": os_m.available_gb,
        "freeZeroGb": 0.0,
        "standbyGb": 0.0,
        "standbySqueezed": standby_squeezed,
        "compMb": 0.0,
        "commitPct": os_m.commit_pct,
        "pagesInSec": 0.0,
        "repurposedSec": 0.0,
        "copyActive": false,
        "copyHitPct": Option::<f64>::None,
        "copyHitDeltaPct": Option::<f64>::None,
        "copyOpsSec": 0.0,
        "softHitPct": Option::<f64>::None,
        "regime": cache_regime,
    }))
}
