use super::types::{DigestWindowQuery, ResolvedDigestWindow};
use chrono::{DateTime, Datelike, Duration, FixedOffset, TimeZone, Utc, Weekday};
use maint_core::config::TelemetryDigestCfg;
use maint_core::error::{MaintError, Result};
use maint_core::logging::parse_utc_datetime as parse_utc_flex;
use maint_core::math::round_n;

pub struct ComputedWindowBounds {
    pub from_utc: DateTime<Utc>,
    pub to_utc: DateTime<Utc>,
    pub prev_from_utc: DateTime<Utc>,
    pub prev_to_utc: DateTime<Utc>,
    pub bucket_kind: String,
    pub tz_offset_minutes: i32,
    pub resolved: ResolvedDigestWindow,
}

#[must_use]
pub fn resolve_tz_offset_minutes(cfg: &TelemetryDigestCfg, query: &DigestWindowQuery) -> i32 {
    if let Some(m) = query.tz_offset_minutes {
        return m.clamp(-720, 840);
    }
    match cfg.timezone_mode.trim().to_ascii_lowercase().as_str() {
        "utc" => 0,
        "offset" => cfg.tz_offset_minutes.unwrap_or(0).clamp(-720, 840),
        _ => maint_win32::query_current_tz_utc_bias_minutes()
            .unwrap_or_else(|| chrono::Local::now().offset().local_minus_utc() / 60),
    }
}

fn parse_week_start(raw: &str) -> Weekday {
    match raw.trim().to_ascii_lowercase().as_str() {
        "sun" | "sunday" => Weekday::Sun,
        "tue" | "tuesday" => Weekday::Tue,
        "wed" | "wednesday" => Weekday::Wed,
        "thu" | "thursday" => Weekday::Thu,
        "fri" | "friday" => Weekday::Fri,
        "sat" | "saturday" => Weekday::Sat,
        _ => Weekday::Mon,
    }
}

#[must_use]
pub fn bucket_key_for_dt(dt: DateTime<Utc>, tz_offset_minutes: i32, bucket_kind: &str) -> String {
    let off = FixedOffset::east_opt(tz_offset_minutes * 60)
        .unwrap_or_else(|| FixedOffset::east_opt(0).unwrap_or_else(|| unreachable!()));
    let local = dt.with_timezone(&off);
    if bucket_kind == "hour" {
        local.format("%Y-%m-%dT%H:00").to_string()
    } else {
        local.format("%Y-%m-%d").to_string()
    }
}

fn build_bucket_keys(
    from_dt: DateTime<Utc>,
    to_dt: DateTime<Utc>,
    tz_offset_minutes: i32,
    bucket_kind: &str,
) -> Vec<String> {
    let mut keys = Vec::new();
    let step = if bucket_kind == "hour" {
        Duration::hours(1)
    } else {
        Duration::days(1)
    };
    let mut cursor = from_dt;
    let limit = if bucket_kind == "hour" { 240 } else { 400 };
    while cursor <= to_dt && keys.len() < limit {
        let k = bucket_key_for_dt(cursor, tz_offset_minutes, bucket_kind);
        if keys.last().is_none_or(|prev| prev != &k) {
            keys.push(k);
        }
        cursor += step;
    }
    let end_k = bucket_key_for_dt(to_dt, tz_offset_minutes, bucket_kind);
    if keys.last().is_none_or(|prev| prev != &end_k) {
        keys.push(end_k);
    }
    keys
}

/// Resolve any preset or custom `[fromUtc, toUtc]` window and its exact previous comparison period.
pub fn resolve_digest_window(
    query: &DigestWindowQuery,
    cfg: &TelemetryDigestCfg,
    now_utc: DateTime<Utc>,
) -> Result<ComputedWindowBounds> {
    let tz_min = resolve_tz_offset_minutes(cfg, query);
    let off = FixedOffset::east_opt(tz_min * 60).ok_or_else(|| {
        MaintError::InvalidConfig(format!("invalid timezone offset minutes: {tz_min}"))
    })?;

    let (kind, label, from_dt, to_dt) = if query.from_utc.is_some() || query.to_utc.is_some() {
        let to_dt = match query
            .to_utc
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(s) => parse_utc_flex(s).ok_or_else(|| {
                MaintError::InvalidConfig(format!("invalid toUtc timestamp `{s}`"))
            })?,
            None => now_utc,
        };
        let from_dt = match query
            .from_utc
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(s) => parse_utc_flex(s).ok_or_else(|| {
                MaintError::InvalidConfig(format!("invalid fromUtc timestamp `{s}`"))
            })?,
            None => {
                let d = query.days.unwrap_or(cfg.custom_days).clamp(0.05, 3650.0);
                to_dt - Duration::seconds((d * 86_400.0).round() as i64)
            }
        };
        if from_dt >= to_dt {
            return Err(MaintError::InvalidConfig(format!(
                "digest fromUtc ({from_dt}) must be earlier than toUtc ({to_dt})"
            )));
        }
        let lbl = format!(
            "{} .. {}",
            from_dt.with_timezone(&off).format("%Y-%m-%d"),
            to_dt.with_timezone(&off).format("%Y-%m-%d")
        );
        ("custom".to_owned(), lbl, from_dt, to_dt)
    } else if let Some(hours) = query.hours.filter(|&h| h > 0) {
        let clamped = hours.clamp(1, 24 * 365);
        let from_dt = now_utc - Duration::hours(clamped);
        let kind = format!("rolling_{clamped}h");
        let lbl = format!("Rolling {clamped}h");
        (kind, lbl, from_dt, now_utc)
    } else if let Some(days) = query.days.filter(|d| d.is_finite() && *d > 0.0) {
        let clamped = days.clamp(0.05, 3650.0);
        let secs = (clamped * 86_400.0).round() as i64;
        let from_dt = now_utc - Duration::seconds(secs);
        let kind = if (clamped - 7.0).abs() < 1e-6 {
            "rolling_7d".to_owned()
        } else {
            format!("custom_{:.1}d", clamped)
        };
        let lbl = format!("Rolling {:.1}d", clamped);
        (kind, lbl, from_dt, now_utc)
    } else {
        let raw_preset = query
            .preset
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&cfg.default_window);
        let norm = raw_preset.to_ascii_lowercase();
        match norm.as_str() {
            "calendar_week" | "weekly" => {
                let local_now = now_utc.with_timezone(&off);
                let anchor = parse_week_start(
                    query
                        .week_start_day
                        .as_deref()
                        .unwrap_or(&cfg.week_start_day),
                );
                let cur_wd = local_now.weekday().num_days_from_monday() as i64;
                let anc_wd = anchor.num_days_from_monday() as i64;
                let days_since_anchor = (cur_wd - anc_wd).rem_euclid(7);
                let start_date = local_now.date_naive() - Duration::days(days_since_anchor);
                let local_start = off
                    .from_local_datetime(&start_date.and_hms_opt(0, 0, 0).unwrap_or_default())
                    .single()
                    .map(|dt| dt.with_timezone(&Utc))
                    .unwrap_or_else(|| now_utc - Duration::days(days_since_anchor));
                let lbl = format!("Week from {}", start_date.format("%Y-%m-%d"));
                ("calendar_week".to_owned(), lbl, local_start, now_utc)
            }
            "rolling_24h" | "24h" | "1d" => (
                "rolling_24h".to_owned(),
                "Rolling 24h".to_owned(),
                now_utc - Duration::hours(24),
                now_utc,
            ),
            "rolling_14d" | "14d" => (
                "rolling_14d".to_owned(),
                "Rolling 14d".to_owned(),
                now_utc - Duration::days(14),
                now_utc,
            ),
            "rolling_30d" | "30d" => (
                "rolling_30d".to_owned(),
                "Rolling 30d".to_owned(),
                now_utc - Duration::days(30),
                now_utc,
            ),
            "custom_days" | "custom" => {
                let clamped = cfg.custom_days.clamp(0.1, 3650.0);
                let secs = (clamped * 86_400.0).round() as i64;
                (
                    "custom_days".to_owned(),
                    format!("Custom {clamped:.1}d"),
                    now_utc - Duration::seconds(secs),
                    now_utc,
                )
            }
            _ => (
                "rolling_7d".to_owned(),
                "Rolling 7d".to_owned(),
                now_utc - Duration::days(7),
                now_utc,
            ),
        }
    };

    let span = to_dt - from_dt;
    let duration_hours = round_n(span.num_seconds() as f64 / 3600.0, 2).max(0.01);
    let prev_to_dt = from_dt;
    let prev_from_dt = from_dt - span;
    let bucket_kind = match query
        .bucket
        .as_deref()
        .map(str::trim)
        .unwrap_or("auto")
        .to_ascii_lowercase()
        .as_str()
    {
        "hour" | "hourly" => "hour".to_owned(),
        "day" | "daily" => "day".to_owned(),
        _ if duration_hours <= 48.0 => "hour".to_owned(),
        _ => "day".to_owned(),
    };

    let bucket_keys = build_bucket_keys(from_dt, to_dt, tz_min, &bucket_kind);
    let resolved = ResolvedDigestWindow {
        kind,
        label,
        from_utc: from_dt.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        to_utc: to_dt.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        prev_from_utc: prev_from_dt.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        prev_to_utc: prev_to_dt.format("%Y-%m-%dT%H:%M:%SZ").to_string(),
        duration_hours,
        bucket_kind: bucket_kind.clone(),
        tz_offset_minutes: tz_min,
        bucket_keys,
    };

    Ok(ComputedWindowBounds {
        from_utc: from_dt,
        to_utc: to_dt,
        prev_from_utc: prev_from_dt,
        prev_to_utc: prev_to_dt,
        bucket_kind,
        tz_offset_minutes: tz_min,
        resolved,
    })
}
