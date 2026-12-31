#[cfg(any(feature = "telemetry-digest", feature = "memory-file-cache-report"))]
use super::trend_types::McThresholds;

#[cfg(any(feature = "telemetry-digest", feature = "memory-file-cache-report"))]
pub(super) struct TrendClassInput<'a> {
    pub used_gib: f64,
    pub commit_pct: f64,
    pub standby_gib: Option<f64>,
    pub free_gib: Option<f64>,
    pub free_zero_gib: Option<f64>,
    pub pages_in_sec: f64,
    pub repurposed_sec: Option<f64>,
    pub copy_active: Option<bool>,
    pub copy_hit_pct: Option<f64>,
    pub copy_ops_sec: Option<f64>,
    pub regime_raw: &'a str,
}

#[cfg(any(feature = "telemetry-digest", feature = "memory-file-cache-report"))]
pub(super) struct TrendClassification {
    pub is_cold_empty: bool,
    pub is_sb_squeezed: bool,
    pub regime: std::borrow::Cow<'static, str>,
    pub likely_active_copy: bool,
    pub high_ops_copy: bool,
}

#[cfg(any(feature = "telemetry-digest", feature = "memory-file-cache-report"))]
pub(super) fn classify_trend_pt(
    inp: &TrendClassInput<'_>,
    cfg: &McThresholds,
) -> TrendClassification {
    let is_cold_empty = inp.standby_gib.is_some_and(|sb| sb < cfg.sb_warn_gib)
        && (inp.free_zero_gib.is_some_and(|fz| fz >= cfg.sb_max_fz_gib)
            || inp.free_gib.is_some_and(|fr| fr >= cfg.sb_max_av_gib)
            || (inp.free_zero_gib.is_none() && inp.free_gib.is_none() && inp.used_gib < 12.0));
    let is_cold_no_pressure = inp.free_gib.is_some_and(|fr| fr >= 12.0)
        && inp.commit_pct < 55.0
        && inp.free_zero_gib.is_none_or(|fz| fz >= 6.0);
    let is_sb_squeezed = inp.standby_gib.is_some_and(|sb| sb < cfg.sb_warn_gib) && !is_cold_empty;
    let ample_standby = inp.standby_gib.is_some_and(|sb| sb >= cfg.cold_sb_min_gib)
        && inp.free_gib.is_none_or(|fr| fr >= cfg.cold_sb_min_gib)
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
