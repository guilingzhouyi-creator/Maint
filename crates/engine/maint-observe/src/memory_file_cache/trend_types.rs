pub(crate) use maint_core::OptF32;
use maint_core::UtcTimestamp;
#[cfg(any(feature = "telemetry-digest", feature = "memory-file-cache-report"))]
use maint_core::config::Policy;
#[cfg(feature = "memory-file-cache-report")]
use serde::{Deserialize, Serialize};
#[cfg(feature = "memory-file-cache-report")]
use serde_json::Value;

/// 1-byte bitfield packing `TrendPt` classification flags and tri-state `copy_active`.
// ALLOW_REASON: flag accessors used across memory-file-cache-report and telemetry-digest profiles.
#[cfg_attr(not(feature = "memory-file-cache-report"), allow(dead_code))]
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct TrendFlags(u8);

// ALLOW_REASON: flag accessors used across memory-file-cache-report and telemetry-digest profiles.
#[cfg_attr(not(feature = "memory-file-cache-report"), allow(dead_code))]
impl TrendFlags {
    const COLD_EMPTY: u8 = 1 << 0;
    const SB_SQUEEZED: u8 = 1 << 1;
    const LIKELY_ACTIVE_COPY: u8 = 1 << 2;
    const HIGH_OPS_COPY: u8 = 1 << 3;
    const COPY_ACTIVE_SOME: u8 = 1 << 4;
    const COPY_ACTIVE_TRUE: u8 = 1 << 5;

    #[inline]
    pub(crate) fn from_standby(
        is_cold_empty: bool,
        is_sb_squeezed: bool,
        copy_active: Option<bool>,
    ) -> Self {
        let mut bits = 0u8;
        if is_cold_empty {
            bits |= Self::COLD_EMPTY;
        }
        if is_sb_squeezed {
            bits |= Self::SB_SQUEEZED;
        }
        if let Some(ca) = copy_active {
            bits |= Self::COPY_ACTIVE_SOME;
            if ca {
                bits |= Self::COPY_ACTIVE_TRUE;
            }
        }
        Self(bits)
    }

    #[inline]
    pub(crate) fn with_copy_heuristics(
        mut self,
        likely_active_copy: bool,
        high_ops_copy: bool,
    ) -> Self {
        if likely_active_copy {
            self.0 |= Self::LIKELY_ACTIVE_COPY;
        }
        if high_ops_copy {
            self.0 |= Self::HIGH_OPS_COPY;
        }
        self
    }

    #[inline]
    pub(crate) fn is_cold_empty(self) -> bool {
        (self.0 & Self::COLD_EMPTY) != 0
    }
    #[inline]
    pub(crate) fn is_sb_squeezed(self) -> bool {
        (self.0 & Self::SB_SQUEEZED) != 0
    }
    #[inline]
    pub(crate) fn likely_active_copy(self) -> bool {
        (self.0 & Self::LIKELY_ACTIVE_COPY) != 0
    }
    #[inline]
    pub(crate) fn high_ops_copy(self) -> bool {
        (self.0 & Self::HIGH_OPS_COPY) != 0
    }
    #[inline]
    pub(crate) fn copy_active(self) -> Option<bool> {
        if (self.0 & Self::COPY_ACTIVE_SOME) == 0 {
            None
        } else {
            Some((self.0 & Self::COPY_ACTIVE_TRUE) != 0)
        }
    }
    #[inline]
    pub(crate) fn set_live_copy_override(&mut self, high_ops: bool) {
        self.0 |= Self::COPY_ACTIVE_SOME | Self::COPY_ACTIVE_TRUE | Self::LIKELY_ACTIVE_COPY;
        if high_ops {
            self.0 |= Self::HIGH_OPS_COPY;
        } else {
            self.0 &= !Self::HIGH_OPS_COPY;
        }
    }
}

/// Zero-heap 13-byte inline UTC hour key (`YYYY-MM-DDTHH`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct IsoHour13([u8; 13]);

impl IsoHour13 {
    #[cfg(any(feature = "telemetry-digest", feature = "memory-file-cache-report"))]
    #[inline]
    pub(crate) fn from_iso_z(s: &str) -> Self {
        let mut buf = *b"1970-01-01T00";
        let bytes = s.as_bytes();
        let n = bytes.len().min(13);
        buf[..n].copy_from_slice(&bytes[..n]);
        Self(buf)
    }

    #[cfg(feature = "memory-file-cache-report")]
    #[inline]
    pub(crate) fn as_str(&self) -> &str {
        std::str::from_utf8(&self.0).unwrap_or("1970-01-01T00")
    }
}

/// Compact interned string pool for recurring process/family driver names in `runtime-trend.jsonl`.
#[cfg(any(feature = "telemetry-digest", feature = "memory-file-cache-report"))]
// ALLOW_REASON: interner methods are exercised under memory-file-cache-report while telemetry-digest shares TrendPt.
#[cfg_attr(not(feature = "memory-file-cache-report"), allow(dead_code))]
#[derive(Debug, Default)]
pub(crate) struct DriverNameInterner {
    names: Vec<Box<str>>,
    index: maint_core::FastHashMap<Box<str>, u16>,
}

#[cfg(any(feature = "telemetry-digest", feature = "memory-file-cache-report"))]
// ALLOW_REASON: interner methods are exercised under memory-file-cache-report while telemetry-digest shares TrendPt.
#[cfg_attr(not(feature = "memory-file-cache-report"), allow(dead_code))]
impl DriverNameInterner {
    pub(crate) fn intern(&mut self, name: &str) -> u16 {
        if let Some(&id) = self.index.get(name) {
            return id;
        }
        let id = u16::try_from(self.names.len()).unwrap_or(u16::MAX);
        if id == u16::MAX {
            return u16::MAX;
        }
        let owned: Box<str> = Box::from(name);
        self.names.push(owned.clone());
        self.index.insert(owned, id);
        id
    }

    #[inline]
    pub(crate) fn resolve(&self, id: u16) -> Option<&str> {
        self.names.get(usize::from(id)).map(Box::as_ref)
    }
}

// ALLOW_REASON: shared runtime-trend fields populated by trend_io even when memory-file-cache-report formatting is disabled.
#[cfg_attr(not(feature = "memory-file-cache-report"), allow(dead_code))]
#[derive(Debug, Clone)]
#[doc(hidden)]
pub struct TrendPt {
    pub(crate) regime: std::borrow::Cow<'static, str>,
    pub(crate) dt: UtcTimestamp,
    pub(crate) used_gib: f32,
    pub(crate) commit_pct: f32,
    pub(crate) comp_mib: f32,
    pub(crate) pages_in_sec: f32,
    pub(crate) standby_gib: OptF32,
    pub(crate) free_zero_gib: OptF32,
    pub(crate) sys_cache_mib: OptF32,
    pub(crate) repurposed_sec: OptF32,
    pub(crate) copy_hit_pct: OptF32,
    pub(crate) copy_boot_pct: OptF32,
    pub(crate) soft_hit_pct: OptF32,
    pub(crate) soft_boot_pct: OptF32,
    pub(crate) top3_mib: [f32; 3],
    pub(crate) top_fam3_mib: [f32; 3],
    pub(crate) top3_ids: [u16; 3],
    pub(crate) top_fam3_ids: [u16; 3],
    pub(crate) ts: IsoHour13,
    pub(crate) top3_len: u8,
    pub(crate) top_fam3_len: u8,
    pub(crate) flags: TrendFlags,
}

#[cfg(feature = "memory-file-cache-report")]
const HOUR_LABELS: [&str; 24] = [
    "00:00", "01:00", "02:00", "03:00", "04:00", "05:00", "06:00", "07:00", "08:00", "09:00",
    "10:00", "11:00", "12:00", "13:00", "14:00", "15:00", "16:00", "17:00", "18:00", "19:00",
    "20:00", "21:00", "22:00", "23:00",
];

#[cfg(feature = "memory-file-cache-report")]
impl TrendPt {
    #[inline]
    pub(crate) fn day_slice(&self) -> &str {
        let s = self.ts.as_str();
        s.get(..10).unwrap_or(s)
    }

    #[inline]
    pub(crate) fn hour_key_slice(&self) -> &str {
        let s = self.ts.as_str();
        s.get(..13).unwrap_or(s)
    }

    #[inline]
    pub(crate) fn hour_label_str(&self) -> &'static str {
        let b = self.ts.as_str().as_bytes();
        if b.len() >= 13 {
            let hi = b[11].wrapping_sub(b'0');
            let lo = b[12].wrapping_sub(b'0');
            if hi < 10 && lo < 10 {
                let hr = (hi as usize) * 10 + (lo as usize);
                if let Some(&lbl) = HOUR_LABELS.get(hr) {
                    return lbl;
                }
            }
        }
        "00:00"
    }
}

// ALLOW_REASON: shared threshold knobs parsed from Policy for trend classification even when memory-file-cache-report is disabled.
#[cfg_attr(not(feature = "memory-file-cache-report"), allow(dead_code))]
pub(crate) struct McThresholds {
    pub(crate) copy_warn_pct: f64,
    pub(crate) copy_min_ops: f64,
    pub(crate) soft_warn_pct: f64,
    pub(crate) sb_warn_gib: f64,
    pub(crate) sb_max_fz_gib: f64,
    pub(crate) sb_max_av_gib: f64,
    pub(crate) cm_pages_warn: f64,
    pub(crate) rep_thrash_lim: f64,
    pub(crate) cold_sb_min_gib: f64,
    pub(crate) commit_warn_pct: f64,
    pub(crate) creep_slope_lim: f64,
}

#[cfg(any(feature = "telemetry-digest", feature = "memory-file-cache-report"))]
impl McThresholds {
    pub(crate) fn from_policy(pol: &Policy) -> Self {
        let m = &pol.runtime_monitoring;
        let t = &pol.thresholds;
        let or = |v: f64, def: f64| if v != 0.0 { v } else { def };
        Self {
            copy_warn_pct: or(m.copy_hit_warn_pct, 70.0),
            copy_min_ops: or(m.copy_active_min_ops_per_sec, 20.0),
            soft_warn_pct: or(m.soft_fault_warn_pct, 80.0),
            sb_warn_gib: or(m.standby_warn_gb, 4.0),
            sb_max_fz_gib: or(m.standby_squeeze_max_free_zero_gb, 2.0),
            sb_max_av_gib: or(m.standby_squeeze_max_avail_gb, 8.0),
            cm_pages_warn: or(m.cache_miss_pages_warn, 5000.0),
            rep_thrash_lim: or(m.repurpose_thrash_per_sec, 5000.0),
            cold_sb_min_gib: or(m.cold_media_standby_min_gb, 8.0),
            commit_warn_pct: t.resolved_commit_warn_percent(),
            creep_slope_lim: or(m.mem_creep_warn_slope_gb_h, 0.4),
        }
    }
}

#[cfg(feature = "memory-file-cache-report")]
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(crate) struct McSpikeMemRaw {
    pub top_runtime: Vec<Value>,
    pub copy_hit_delta_pct: Option<f64>,
    pub top_io3: Vec<String>,
    pub commit_pct: Option<f64>,
    pub standby_gb: Option<f64>,
    pub free_gb: Option<f64>,
    pub repurposed_sec: Option<f64>,
    pub used_gb: Option<f64>,
    pub pages_in_sec: Option<f64>,
    pub soft_hit_pct: Option<f64>,
    pub regime: Option<String>,
}

#[cfg(feature = "memory-file-cache-report")]
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(crate) struct McSpikeRawRow {
    pub ts: Option<String>,
    pub source: Option<String>,
    pub triggers: Vec<String>,
    pub mem: Option<McSpikeMemRaw>,
}

#[cfg(feature = "memory-file-cache-report")]
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(crate) struct McBootFamilyRaw {
    pub family: Option<String>,
    pub priv_mb: Option<f64>,
}

#[cfg(feature = "memory-file-cache-report")]
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub(crate) struct McBootRawRow {
    pub boot_time_utc: Option<String>,
    pub core_boot_priv_gb: Option<f64>,
    pub early_app_priv_gb: Option<f64>,
    pub used_gb: Option<f64>,
    pub compressed_mb: Option<f64>,
    pub pagefile_peak_mb: Option<f64>,
    pub sys_main_state: Option<String>,
    pub hiberboot_enabled: Option<i64>,
    pub core_top_families: Vec<McBootFamilyRaw>,
    pub peak_used_gb: Option<f64>,
    pub peak_commit_pct: Option<f64>,
    pub peak_boot_cpu_pct: Option<f64>,
    pub startup_offenders: Vec<String>,
}
