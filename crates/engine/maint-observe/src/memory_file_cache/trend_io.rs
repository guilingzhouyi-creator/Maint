#[cfg(any(feature = "telemetry-digest", feature = "memory-file-cache-report"))]
use super::trend_classify::{TrendClassInput, classify_trend_pt};
#[cfg(any(feature = "telemetry-digest", feature = "memory-file-cache-report"))]
use super::trend_types::{
    DriverNameInterner, IsoHour13, McThresholds, OptF32, TrendFlags, TrendPt,
};
#[cfg(any(feature = "telemetry-digest", feature = "memory-file-cache-report"))]
use maint_core::logging::parse_utc_datetime as parse_utc_flex;
#[cfg(feature = "memory-file-cache-report")]
use maint_core::math::round_n;
#[cfg(feature = "memory-file-cache-report")]
use maint_core::store::RollingStore;
#[cfg(any(feature = "telemetry-digest", feature = "memory-file-cache-report"))]
use maint_core::{CivilDate, UtcTimestamp};
#[cfg(any(feature = "telemetry-digest", feature = "memory-file-cache-report"))]
use serde::{Deserialize, Deserializer};
#[cfg(any(feature = "telemetry-digest", feature = "memory-file-cache-report"))]
use std::fs::File;
#[cfg(any(feature = "telemetry-digest", feature = "memory-file-cache-report"))]
use std::path::Path;

#[cfg(feature = "memory-file-cache-report")]
#[derive(Default, serde::Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub(super) struct RawHistMetricRow {
    pub ts: Option<String>,
    pub mem_used_gib: Option<f64>,
    pub commit_pct: Option<f64>,
    pub standby_gib: Option<f64>,
    pub free_zero_gib: Option<f64>,
    pub pages_in_sec: Option<f64>,
    pub core_boot_priv_gib: Option<f64>,
}

#[cfg(feature = "memory-file-cache-report")]
pub(super) fn read_hist_metrics_typed(path: &Path) -> Vec<RawHistMetricRow> {
    RollingStore::<RawHistMetricRow>::new(path, 0).read_all()
}

#[cfg(any(feature = "telemetry-digest", feature = "memory-file-cache-report"))]
struct InlineStr3<'a> {
    items: [std::borrow::Cow<'a, str>; 3],
    len: usize,
}

#[cfg(any(feature = "telemetry-digest", feature = "memory-file-cache-report"))]
impl Default for InlineStr3<'_> {
    fn default() -> Self {
        Self {
            items: [
                std::borrow::Cow::Borrowed(""),
                std::borrow::Cow::Borrowed(""),
                std::borrow::Cow::Borrowed(""),
            ],
            len: 0,
        }
    }
}

#[cfg(any(feature = "telemetry-digest", feature = "memory-file-cache-report"))]
impl<'de: 'a, 'a> Deserialize<'de> for InlineStr3<'a> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct SeqVisitor;
        impl<'de> serde::de::Visitor<'de> for SeqVisitor {
            type Value = InlineStr3<'de>;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a sequence of up to 3 driver strings")
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let mut out = InlineStr3::default();
                while let Some(s) = seq.next_element::<std::borrow::Cow<'de, str>>()? {
                    if out.len < 3 {
                        out.items[out.len] = s;
                        out.len += 1;
                    }
                }
                Ok(out)
            }
            fn visit_unit<E: serde::de::Error>(self) -> std::result::Result<Self::Value, E> {
                Ok(InlineStr3::default())
            }
        }
        deserializer.deserialize_any(SeqVisitor)
    }
}

#[cfg(any(feature = "telemetry-digest", feature = "memory-file-cache-report"))]
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawTrendLine<'a> {
    #[serde(borrow, default)]
    ts: Option<std::borrow::Cow<'a, str>>,
    #[serde(default)]
    used_gb: Option<f64>,
    #[serde(default)]
    copy_active: Option<bool>,
    #[serde(default)]
    copy_hit_delta_pct: Option<f64>,
    #[serde(default)]
    pages_in_sec: Option<f64>,
    #[serde(default)]
    copy_ops_sec: Option<f64>,
    #[serde(default)]
    soft_hit_pct: Option<f64>,
    #[serde(default)]
    repurposed_sec: Option<f64>,
    #[serde(default)]
    free_gb: Option<f64>,
    #[serde(default)]
    free_zero_gb: Option<f64>,
    #[serde(default)]
    standby_gb: Option<f64>,
    #[serde(default)]
    commit_pct: Option<f64>,
    #[serde(default)]
    comp_mb: Option<f64>,
    #[serde(default)]
    sys_cache_mb: Option<f64>,
    #[serde(default)]
    copy_boot_pct: Option<f64>,
    #[serde(default)]
    soft_boot_pct: Option<f64>,
    #[serde(borrow, default)]
    regime: Option<std::borrow::Cow<'a, str>>,
    #[serde(borrow, default)]
    top3: InlineStr3<'a>,
    #[serde(borrow, default)]
    top_fam3: InlineStr3<'a>,
}

#[cfg(any(feature = "telemetry-digest", feature = "memory-file-cache-report"))]
#[inline]
fn parse_2d(b: &[u8]) -> Option<u32> {
    let d0 = b[0].wrapping_sub(b'0');
    let d1 = b[1].wrapping_sub(b'0');
    (d0 < 10 && d1 < 10).then_some((d0 as u32) * 10 + (d1 as u32))
}

#[cfg(any(feature = "telemetry-digest", feature = "memory-file-cache-report"))]
#[inline]
fn parse_4d(b: &[u8]) -> Option<i32> {
    let hi = parse_2d(&b[0..2])? as i32;
    let lo = parse_2d(&b[2..4])? as i32;
    Some(hi * 100 + lo)
}

#[cfg(any(feature = "telemetry-digest", feature = "memory-file-cache-report"))]
#[inline]
fn parse_iso_utc_z_fast(raw: &str) -> Option<(UtcTimestamp, bool)> {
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
        let ts = CivilDate::from_ymd_opt(yr, mo, dy)?.and_hms_utc(hr, mn, sc, 0)?;
        return Some((ts, true));
    }
    parse_utc_flex(raw).map(|dt| (dt, false))
}

#[cfg(any(feature = "telemetry-digest", feature = "memory-file-cache-report"))]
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

/// Stream-read and visit `runtime-trend.jsonl` points with optional UTC cutoff pre-filter.
#[cfg(any(feature = "telemetry-digest", feature = "memory-file-cache-report"))]
pub(crate) fn for_each_trend_pt_windowed(
    path: &Path,
    cfg: &McThresholds,
    cutoff_utc: Option<UtcTimestamp>,
    include_drivers: bool,
    mut on_pt: impl FnMut(TrendPt),
) {
    let mut dummy_interner = DriverNameInterner::default();
    for_each_trend_pt_windowed_with_interner(
        path,
        cfg,
        cutoff_utc,
        include_drivers.then_some(&mut dummy_interner),
        &mut on_pt,
    );
}

#[cfg(any(feature = "telemetry-digest", feature = "memory-file-cache-report"))]
fn for_each_trend_pt_windowed_with_interner(
    path: &Path,
    cfg: &McThresholds,
    cutoff_utc: Option<UtcTimestamp>,
    mut interner: Option<&mut DriverNameInterner>,
    on_pt: &mut dyn FnMut(TrendPt),
) {
    let Ok(f) = File::open(path) else {
        return;
    };
    let _ = maint_core::for_each_matching_line_memchr(f, b"\"usedGb\"", |_, raw| {
        if let Some(cutoff) = cutoff_utc
            && let Some(ts_slice) = extract_inline_iso_ts(raw)
            && let Some((dt, true)) = parse_iso_utc_z_fast(ts_slice)
            && dt < cutoff
        {
            return;
        }
        if let Ok(parsed) = maint_core::from_json_bytes::<RawTrendLine<'_>>(raw)
            && let Some(pt) = build_trend_pt_from_raw(parsed, cfg, interner.as_deref_mut())
            && cutoff_utc.is_none_or(|c| pt.dt >= c)
        {
            on_pt(pt);
        }
    });
}

/// Stream-read `runtime-trend.jsonl` with interned driver names and optional UTC cutoff.
#[cfg(feature = "memory-file-cache-report")]
#[must_use]
pub(crate) fn read_trend_pts_windowed_interned(
    path: &Path,
    cfg: &McThresholds,
    cutoff_utc: Option<UtcTimestamp>,
    interner: &mut DriverNameInterner,
) -> Vec<TrendPt> {
    let cap_hint =
        std::fs::metadata(path).map_or(256, |m| (m.len() / 220).clamp(16, 4096) as usize);
    let mut out = Vec::with_capacity(cap_hint);
    for_each_trend_pt_windowed_with_interner(path, cfg, cutoff_utc, Some(interner), &mut |pt| {
        out.push(pt)
    });
    out
}

#[must_use]
#[cfg(feature = "memory-file-cache-report")]
pub(crate) fn read_trend_pts_fast_interned(
    path: &Path,
    cfg: &McThresholds,
    interner: &mut DriverNameInterner,
) -> Vec<TrendPt> {
    read_trend_pts_windowed_interned(path, cfg, None, interner)
}

#[cfg(any(feature = "telemetry-digest", feature = "memory-file-cache-report"))]
fn parse_mib_token(raw: &str) -> Option<f32> {
    let clean = raw
        .trim()
        .trim_end_matches("MiB")
        .trim_end_matches("MB")
        .trim();
    clean.parse::<f32>().ok()
}

#[cfg(any(feature = "telemetry-digest", feature = "memory-file-cache-report"))]
pub(super) fn intern_top3_tokens<'a, I>(
    tokens: I,
    interner: Option<&mut DriverNameInterner>,
    is_family: bool,
) -> ([u16; 3], [f32; 3], u8)
where
    I: IntoIterator<Item = &'a str>,
{
    let mut ids = [0u16; 3];
    let mut mibs = [0.0f32; 3];
    let mut len = 0u8;
    let Some(pool) = interner else {
        return (ids, mibs, 0);
    };
    for tok in tokens {
        if len >= 3 {
            break;
        }
        let parsed = if is_family {
            tok.split_once(':').and_then(|(fam, mb_s)| {
                (!fam.contains('#'))
                    .then(|| parse_mib_token(mb_s).map(|mv| (fam, mv)))
                    .flatten()
            })
        } else {
            tok.rsplit_once(':').and_then(|(head, mb_s)| {
                head.split_once('#')
                    .and_then(|(fam, _)| parse_mib_token(mb_s).map(|mv| (fam, mv)))
            })
        };
        if let Some((fam, mv)) = parsed {
            let id = pool.intern(fam);
            if id != u16::MAX {
                let idx = usize::from(len);
                ids[idx] = id;
                mibs[idx] = mv;
                len += 1;
            }
        }
    }
    (ids, mibs, len)
}

#[cfg(any(feature = "telemetry-digest", feature = "memory-file-cache-report"))]
fn build_trend_pt_from_raw(
    raw: RawTrendLine<'_>,
    cfg: &McThresholds,
    mut interner: Option<&mut DriverNameInterner>,
) -> Option<TrendPt> {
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
            regime_raw: raw.regime.as_deref().unwrap_or_default(),
        },
        cfg,
    );

    let ts = if exact_iso_z {
        IsoHour13::from_iso_z(ts_raw.as_ref())
    } else {
        IsoHour13::from_iso_z(&dt.to_iso_z())
    };

    let (top3_ids, top3_mib, top3_len) = intern_top3_tokens(
        raw.top3.items[..raw.top3.len]
            .iter()
            .map(std::borrow::Cow::as_ref),
        interner.as_deref_mut(),
        false,
    );
    let (top_fam3_ids, top_fam3_mib, top_fam3_len) = intern_top3_tokens(
        raw.top_fam3.items[..raw.top_fam3.len]
            .iter()
            .map(std::borrow::Cow::as_ref),
        interner,
        true,
    );

    Some(TrendPt {
        regime: cls.regime,
        dt,
        used_gib: row_used as f32,
        commit_pct: row_commit as f32,
        comp_mib: raw.comp_mb.unwrap_or(0.0) as f32,
        pages_in_sec: pin as f32,
        standby_gib: OptF32::from_opt(row_sb),
        free_zero_gib: OptF32::from_opt(row_fz),
        sys_cache_mib: OptF32::from_opt(raw.sys_cache_mb),
        repurposed_sec: OptF32::from_opt(rep_s),
        copy_hit_pct: OptF32::from_opt(c_hit),
        copy_boot_pct: OptF32::from_opt(raw.copy_boot_pct),
        soft_hit_pct: OptF32::from_opt(soft_h),
        soft_boot_pct: OptF32::from_opt(raw.soft_boot_pct),
        top3_mib,
        top_fam3_mib,
        top3_ids,
        top_fam3_ids,
        ts,
        top3_len,
        top_fam3_len,
        flags: TrendFlags::from_standby(cls.is_cold_empty, cls.is_sb_squeezed, copy_act)
            .with_copy_heuristics(cls.likely_active_copy, cls.high_ops_copy),
    })
}

#[cfg(feature = "memory-file-cache-report")]
pub(super) fn avg_opt(vals: &[f64], digits: i32) -> Option<f64> {
    (!vals.is_empty()).then(|| round_n(vals.iter().sum::<f64>() / vals.len() as f64, digits))
}
