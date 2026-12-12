//! Zero-dependency OS-agnostic UTC & Civil Calendar time engine replacing `chrono`.
//! Uses Howard Hinnant's proleptic Gregorian calendar algorithms (`civil_from_days` / `days_from_civil`).

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::ops::{Add, Sub};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const SECS_PER_MIN: i64 = 60;
const SECS_PER_HOUR: i64 = 3_600;
const SECS_PER_DAY: i64 = 86_400;
const NANOS_PER_SEC: u32 = 1_000_000_000;
const NANOS_PER_SEC_I128: i128 = 1_000_000_000;

/// Signed nanosecond-granularity duration replacing `chrono::Duration`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct TimeDelta {
    nanos: i128,
}

impl TimeDelta {
    pub const ZERO: Self = Self { nanos: 0 };

    #[inline]
    #[must_use]
    pub const fn milliseconds(ms: i64) -> Self {
        Self {
            nanos: (ms as i128) * 1_000_000,
        }
    }

    #[inline]
    #[must_use]
    pub const fn seconds(secs: i64) -> Self {
        Self {
            nanos: (secs as i128) * NANOS_PER_SEC_I128,
        }
    }

    #[inline]
    #[must_use]
    pub const fn minutes(mins: i64) -> Self {
        Self::seconds(mins.saturating_mul(SECS_PER_MIN))
    }

    #[inline]
    #[must_use]
    pub const fn hours(hrs: i64) -> Self {
        Self::seconds(hrs.saturating_mul(SECS_PER_HOUR))
    }

    #[inline]
    #[must_use]
    pub const fn days(days: i64) -> Self {
        Self::seconds(days.saturating_mul(SECS_PER_DAY))
    }

    #[inline]
    #[must_use]
    pub const fn num_milliseconds(self) -> i64 {
        (self.nanos / 1_000_000) as i64
    }

    #[inline]
    #[must_use]
    pub const fn num_seconds(self) -> i64 {
        (self.nanos / NANOS_PER_SEC_I128) as i64
    }

    #[inline]
    #[must_use]
    pub const fn num_minutes(self) -> i64 {
        self.num_seconds() / SECS_PER_MIN
    }

    #[inline]
    #[must_use]
    pub const fn num_hours(self) -> i64 {
        self.num_seconds() / SECS_PER_HOUR
    }

    #[inline]
    #[must_use]
    pub const fn num_days(self) -> i64 {
        self.num_seconds() / SECS_PER_DAY
    }
}

/// ISO weekday (`Mon = 0 .. Sun = 6`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Weekday {
    Mon,
    Tue,
    Wed,
    Thu,
    Fri,
    Sat,
    Sun,
}

impl Weekday {
    #[inline]
    #[must_use]
    pub const fn num_days_from_monday(self) -> u32 {
        match self {
            Self::Mon => 0,
            Self::Tue => 1,
            Self::Wed => 2,
            Self::Thu => 3,
            Self::Fri => 4,
            Self::Sat => 5,
            Self::Sun => 6,
        }
    }
}

/// Proleptic Gregorian calendar date (`YYYY-MM-DD`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CivilDate {
    pub year: i32,
    pub month: u8,
    pub day: u8,
}

#[inline]
#[must_use]
pub const fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

#[inline]
#[must_use]
pub const fn days_in_month(year: i32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant `days_from_civil`: signed days since `1970-01-01`.
#[inline]
#[must_use]
pub const fn days_from_civil(y: i32, m: u32, d: u32) -> i64 {
    let mut yr = y as i64;
    if m <= 2 {
        yr -= 1;
    }
    let era = if yr >= 0 { yr } else { yr - 399 } / 400;
    let yoe = yr - era * 400; // [0, 399]
    let m_adj = if m > 2 { m - 3 } else { m + 9 } as i64; // [0, 11]
    let doy = (153 * m_adj + 2) / 5 + (d as i64) - 1; // [0, 365]
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy; // [0, 146096]
    era * 146_097 + doe - 719_468
}

/// Howard Hinnant `civil_from_days`: converts signed days since `1970-01-01` to `(year, month, day)`.
#[inline]
#[must_use]
pub const fn civil_from_days(z: i64) -> (i32, u8, u8) {
    let z_shift = z + 719_468;
    let era = if z_shift >= 0 {
        z_shift
    } else {
        z_shift - 146_096
    } / 146_097;
    let doe = z_shift - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365; // [0, 399]
    let mut y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    if m <= 2 {
        y += 1;
    }
    (y as i32, m as u8, d as u8)
}

impl CivilDate {
    #[must_use]
    pub const fn from_ymd_opt(year: i32, month: u32, day: u32) -> Option<Self> {
        let dim = days_in_month(year, month);
        if dim == 0 || day == 0 || day > dim {
            return None;
        }
        Some(Self {
            year,
            month: month as u8,
            day: day as u8,
        })
    }

    #[must_use]
    pub fn parse_ymd(raw: &str) -> Option<Self> {
        let b = raw.trim().as_bytes();
        if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
            return None;
        }
        let y = parse_u32_ascii(&b[0..4])? as i32;
        let m = parse_u32_ascii(&b[5..7])?;
        let d = parse_u32_ascii(&b[8..10])?;
        Self::from_ymd_opt(y, m, d)
    }

    #[inline]
    #[must_use]
    pub const fn days_since_epoch(self) -> i64 {
        days_from_civil(self.year, self.month as u32, self.day as u32)
    }

    #[inline]
    #[must_use]
    pub const fn from_days_since_epoch(days: i64) -> Self {
        let (year, month, day) = civil_from_days(days);
        Self { year, month, day }
    }

    #[inline]
    #[must_use]
    pub const fn add_days(self, delta: i64) -> Self {
        Self::from_days_since_epoch(self.days_since_epoch().saturating_add(delta))
    }

    #[inline]
    #[must_use]
    pub const fn sub_days(self, delta: i64) -> Self {
        Self::from_days_since_epoch(self.days_since_epoch().saturating_sub(delta))
    }

    #[inline]
    #[must_use]
    pub const fn weekday(self) -> Weekday {
        // 1970-01-01 was Thursday (index 3 when Monday = 0).
        match (self.days_since_epoch() + 3).rem_euclid(7) {
            0 => Weekday::Mon,
            1 => Weekday::Tue,
            2 => Weekday::Wed,
            3 => Weekday::Thu,
            4 => Weekday::Fri,
            5 => Weekday::Sat,
            _ => Weekday::Sun,
        }
    }

    /// 0-based day of year (`0..=365`).
    #[inline]
    #[must_use]
    pub const fn ordinal0(self) -> u32 {
        let jan1 = days_from_civil(self.year, 1, 1);
        let cur = self.days_since_epoch();
        (cur - jan1) as u32
    }

    #[must_use]
    pub const fn and_hms_opt(self, hour: u32, minute: u32, second: u32) -> Option<CivilDateTime> {
        self.and_hms_nano_opt(hour, minute, second, 0)
    }

    #[must_use]
    pub const fn and_hms_nano_opt(
        self,
        hour: u32,
        minute: u32,
        second: u32,
        nanos: u32,
    ) -> Option<CivilDateTime> {
        if hour > 23 || minute > 59 || second > 59 || nanos >= NANOS_PER_SEC {
            return None;
        }
        Some(CivilDateTime {
            date: self,
            hour: hour as u8,
            minute: minute as u8,
            second: second as u8,
            nanos,
        })
    }

    #[must_use]
    pub const fn and_hms_utc(
        self,
        hour: u32,
        minute: u32,
        second: u32,
        nanos: u32,
    ) -> Option<UtcTimestamp> {
        let Some(cdt) = self.and_hms_nano_opt(hour, minute, second, nanos) else {
            return None;
        };
        Some(cdt.to_utc())
    }

    #[must_use]
    pub const fn to_utc_midnight(self) -> UtcTimestamp {
        UtcTimestamp {
            secs: self.days_since_epoch().saturating_mul(SECS_PER_DAY),
            nanos: 0,
        }
    }

    #[must_use]
    pub fn to_ymd_string(self) -> String {
        format!("{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }
}

impl fmt::Display for CivilDate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:04}-{:02}-{:02}", self.year, self.month, self.day)
    }
}

/// Proleptic Gregorian wall-clock date + time (`YYYY-MM-DD HH:MM:SS(.nnnnnnnnn)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CivilDateTime {
    pub date: CivilDate,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
    pub nanos: u32,
}

impl CivilDateTime {
    #[inline]
    #[must_use]
    pub const fn to_utc(self) -> UtcTimestamp {
        let secs = self.date.days_since_epoch().saturating_mul(SECS_PER_DAY)
            + (self.hour as i64) * SECS_PER_HOUR
            + (self.minute as i64) * SECS_PER_MIN
            + (self.second as i64);
        UtcTimestamp {
            secs,
            nanos: self.nanos,
        }
    }

    #[must_use]
    pub fn to_ymd(self) -> String {
        self.date.to_ymd_string()
    }

    #[must_use]
    pub fn to_space_hm(self) -> String {
        format!(
            "{:04}-{:02}-{:02} {:02}:{:02}",
            self.date.year, self.date.month, self.date.day, self.hour, self.minute
        )
    }

    #[must_use]
    pub fn to_hour_zero_key(self) -> String {
        format!(
            "{:04}-{:02}-{:02}T{:02}:00",
            self.date.year, self.date.month, self.date.day, self.hour
        )
    }

    /// Parse `YYYY-MM-DD HH:MM:SS(.frac)?` (`Z` optional) into `CivilDateTime`.
    #[must_use]
    pub fn parse_space_hms(raw: &str) -> Option<Self> {
        let s = raw.trim().strip_suffix('Z').unwrap_or_else(|| raw.trim());
        let b = s.as_bytes();
        if b.len() < 19 {
            return None;
        }
        if b[4] != b'-'
            || b[7] != b'-'
            || (b[10] != b' ' && b[10] != b'T')
            || b[13] != b':'
            || b[16] != b':'
        {
            return None;
        }
        let y = parse_u32_ascii(&b[0..4])? as i32;
        let m = parse_u32_ascii(&b[5..7])?;
        let d = parse_u32_ascii(&b[8..10])?;
        let hh = parse_u32_ascii(&b[11..13])?;
        let mm = parse_u32_ascii(&b[14..16])?;
        let ss = parse_u32_ascii(&b[17..19])?;
        let nanos = if b.len() > 19 {
            if b[19] != b'.' || b.len() == 20 {
                return None;
            }
            parse_frac_nanos(&b[20..])?
        } else {
            0
        };
        CivilDate::from_ymd_opt(y, m, d)?.and_hms_nano_opt(hh, mm, ss, nanos)
    }
}

/// Fixed-offset civil timestamp (`UTC+offset_minutes`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OffsetDateTime {
    pub civil: CivilDateTime,
    pub offset_minutes: i32,
}

impl OffsetDateTime {
    #[inline]
    #[must_use]
    pub const fn date(self) -> CivilDate {
        self.civil.date
    }

    #[inline]
    #[must_use]
    pub const fn weekday(self) -> Weekday {
        self.civil.date.weekday()
    }

    #[must_use]
    pub fn to_ymd(self) -> String {
        self.civil.to_ymd()
    }

    #[must_use]
    pub fn to_space_hm(self) -> String {
        self.civil.to_space_hm()
    }

    #[must_use]
    pub fn to_hour_zero_key(self) -> String {
        self.civil.to_hour_zero_key()
    }

    #[must_use]
    pub fn to_rfc3339(self) -> String {
        if self.offset_minutes == 0 {
            return format!(
                "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
                self.civil.date.year,
                self.civil.date.month,
                self.civil.date.day,
                self.civil.hour,
                self.civil.minute,
                self.civil.second
            );
        }
        let sign = if self.offset_minutes >= 0 { '+' } else { '-' };
        let abs_m = self.offset_minutes.unsigned_abs();
        let oh = abs_m / 60;
        let om = abs_m % 60;
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}{sign}{oh:02}:{om:02}",
            self.civil.date.year,
            self.civil.date.month,
            self.civil.date.day,
            self.civil.hour,
            self.civil.minute,
            self.civil.second
        )
    }
}

/// Zero-dependency UTC timestamp (`secs` since Unix epoch + `nanos` subsecond).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct UtcTimestamp {
    secs: i64,
    nanos: u32,
}

impl UtcTimestamp {
    pub const UNIX_EPOCH: Self = Self { secs: 0, nanos: 0 };

    #[inline]
    #[must_use]
    pub fn now() -> Self {
        Self::from(SystemTime::now())
    }

    #[inline]
    #[must_use]
    pub const fn from_secs(secs: i64) -> Self {
        Self { secs, nanos: 0 }
    }

    #[inline]
    #[must_use]
    pub const fn from_timestamp(secs: i64, nanos: u32) -> Option<Self> {
        if nanos >= NANOS_PER_SEC {
            return None;
        }
        Some(Self { secs, nanos })
    }

    #[inline]
    #[must_use]
    pub const fn from_timestamp_millis(ms: i64) -> Option<Self> {
        let secs = ms.div_euclid(1000);
        let rem_ms = ms.rem_euclid(1000) as u32;
        Some(Self {
            secs,
            nanos: rem_ms * 1_000_000,
        })
    }

    #[inline]
    #[must_use]
    pub const fn timestamp(self) -> i64 {
        self.secs
    }

    #[inline]
    #[must_use]
    pub const fn timestamp_millis(self) -> i64 {
        self.secs
            .saturating_mul(1000)
            .saturating_add((self.nanos / 1_000_000) as i64)
    }

    #[inline]
    #[must_use]
    pub const fn timestamp_subsec_nanos(self) -> u32 {
        self.nanos
    }

    #[inline]
    #[must_use]
    pub const fn signed_duration_since(self, earlier: Self) -> TimeDelta {
        let total_nanos = (self.secs as i128 - earlier.secs as i128) * NANOS_PER_SEC_I128
            + (self.nanos as i128 - earlier.nanos as i128);
        TimeDelta { nanos: total_nanos }
    }

    #[inline]
    #[must_use]
    pub const fn civil_utc(self) -> CivilDateTime {
        let days = self.secs.div_euclid(SECS_PER_DAY);
        let rem = self.secs.rem_euclid(SECS_PER_DAY) as u32;
        let date = CivilDate::from_days_since_epoch(days);
        let hour = (rem / 3_600) as u8;
        let minute = ((rem % 3_600) / 60) as u8;
        let second = (rem % 60) as u8;
        CivilDateTime {
            date,
            hour,
            minute,
            second,
            nanos: self.nanos,
        }
    }

    #[inline]
    #[must_use]
    pub const fn date_utc(self) -> CivilDate {
        self.civil_utc().date
    }

    #[inline]
    #[must_use]
    pub const fn year(self) -> i32 {
        self.date_utc().year
    }

    #[inline]
    #[must_use]
    pub const fn month(self) -> u32 {
        self.date_utc().month as u32
    }

    #[inline]
    #[must_use]
    pub const fn day(self) -> u32 {
        self.date_utc().day as u32
    }

    #[inline]
    #[must_use]
    pub const fn ordinal0(self) -> u32 {
        self.date_utc().ordinal0()
    }

    #[inline]
    #[must_use]
    pub const fn with_offset_minutes(self, offset_minutes: i32) -> Option<OffsetDateTime> {
        if offset_minutes < -1440 || offset_minutes > 1440 {
            return None;
        }
        let shifted = Self {
            secs: self
                .secs
                .saturating_add((offset_minutes as i64) * SECS_PER_MIN),
            nanos: self.nanos,
        };
        Some(OffsetDateTime {
            civil: shifted.civil_utc(),
            offset_minutes,
        })
    }

    /// Format as `%Y-%m-%dT%H:%M:%SZ`.
    #[must_use]
    pub fn to_iso_z(self) -> String {
        let c = self.civil_utc();
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
            c.date.year, c.date.month, c.date.day, c.hour, c.minute, c.second
        )
    }

    /// Format as RFC3339 seconds precision (`%Y-%m-%dT%H:%M:%SZ`).
    #[inline]
    #[must_use]
    pub fn to_rfc3339(self) -> String {
        self.to_iso_z()
    }

    /// Format as `%Y-%m-%dT%H:%M:%S%.3fZ`.
    #[must_use]
    pub fn to_iso_millis_z(self) -> String {
        let c = self.civil_utc();
        let ms = c.nanos / 1_000_000;
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{ms:03}Z",
            c.date.year, c.date.month, c.date.day, c.hour, c.minute, c.second
        )
    }

    /// Format as `%Y-%m-%dT%H:%M:%S`.
    #[must_use]
    pub fn to_iso_no_z(self) -> String {
        let c = self.civil_utc();
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
            c.date.year, c.date.month, c.date.day, c.hour, c.minute, c.second
        )
    }

    /// Format as `%Y%m%dT%H%M%SZ`.
    #[must_use]
    pub fn to_compact_iso(self) -> String {
        let c = self.civil_utc();
        format!(
            "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
            c.date.year, c.date.month, c.date.day, c.hour, c.minute, c.second
        )
    }

    /// Format as `%Y%m%d%H%M%S`.
    #[must_use]
    pub fn to_compact_14(self) -> String {
        let c = self.civil_utc();
        format!(
            "{:04}{:02}{:02}{:02}{:02}{:02}",
            c.date.year, c.date.month, c.date.day, c.hour, c.minute, c.second
        )
    }

    /// Format as `%Y-%m-%d`.
    #[must_use]
    pub fn to_ymd(self) -> String {
        self.date_utc().to_ymd_string()
    }

    /// Format as `%Y-%m`.
    #[must_use]
    pub fn to_ym(self) -> String {
        let d = self.date_utc();
        format!("{:04}-{:02}", d.year, d.month)
    }

    /// Format as `%Y%m%d`.
    #[must_use]
    pub fn to_compact_ymd(self) -> String {
        let d = self.date_utc();
        format!("{:04}{:02}{:02}", d.year, d.month, d.day)
    }

    /// Format as `%Y-%m-%dZ`.
    #[must_use]
    pub fn to_date_z(self) -> String {
        let d = self.date_utc();
        format!("{:04}-{:02}-{:02}Z", d.year, d.month, d.day)
    }

    /// Format as `%H:%M:%S`.
    #[must_use]
    pub fn to_hms(self) -> String {
        let c = self.civil_utc();
        format!("{:02}:{:02}:{:02}", c.hour, c.minute, c.second)
    }

    /// Format as `%Y-%m-%d %H:%M:%S`.
    #[must_use]
    pub fn to_space_hms(self) -> String {
        let c = self.civil_utc();
        format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            c.date.year, c.date.month, c.date.day, c.hour, c.minute, c.second
        )
    }

    /// Format as `%Y-%m-%d %H:%M:%SZ`.
    #[must_use]
    pub fn to_space_hms_z(self) -> String {
        let c = self.civil_utc();
        format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}Z",
            c.date.year, c.date.month, c.date.day, c.hour, c.minute, c.second
        )
    }

    /// Format as `%Y-%m-%d %H:%M`.
    #[must_use]
    pub fn to_space_hm(self) -> String {
        let c = self.civil_utc();
        format!(
            "{:04}-{:02}-{:02} {:02}:{:02}",
            c.date.year, c.date.month, c.date.day, c.hour, c.minute
        )
    }

    /// Format as `%Y-%m-%dT%H`.
    #[must_use]
    pub fn to_hour_key(self) -> String {
        let c = self.civil_utc();
        format!(
            "{:04}-{:02}-{:02}T{:02}",
            c.date.year, c.date.month, c.date.day, c.hour
        )
    }
}

impl From<SystemTime> for UtcTimestamp {
    fn from(st: SystemTime) -> Self {
        match st.duration_since(UNIX_EPOCH) {
            Ok(d) => Self {
                secs: i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
                nanos: d.subsec_nanos(),
            },
            Err(e) => {
                let d = e.duration();
                let s = i64::try_from(d.as_secs()).unwrap_or(i64::MAX);
                let ns = d.subsec_nanos();
                if ns == 0 {
                    Self { secs: -s, nanos: 0 }
                } else {
                    Self {
                        secs: -s - 1,
                        nanos: NANOS_PER_SEC - ns,
                    }
                }
            }
        }
    }
}

impl From<UtcTimestamp> for SystemTime {
    fn from(ts: UtcTimestamp) -> Self {
        if ts.secs >= 0 {
            UNIX_EPOCH + Duration::new(ts.secs as u64, ts.nanos)
        } else {
            let abs_secs = ts.secs.unsigned_abs();
            if ts.nanos == 0 {
                UNIX_EPOCH - Duration::from_secs(abs_secs)
            } else {
                UNIX_EPOCH - Duration::new(abs_secs - 1, NANOS_PER_SEC - ts.nanos)
            }
        }
    }
}

impl Add<TimeDelta> for UtcTimestamp {
    type Output = Self;

    #[inline]
    fn add(self, rhs: TimeDelta) -> Self {
        let total = (self.secs as i128) * NANOS_PER_SEC_I128 + (self.nanos as i128) + rhs.nanos;
        Self {
            secs: total.div_euclid(NANOS_PER_SEC_I128) as i64,
            nanos: total.rem_euclid(NANOS_PER_SEC_I128) as u32,
        }
    }
}

impl Sub<TimeDelta> for UtcTimestamp {
    type Output = Self;

    #[inline]
    fn sub(self, rhs: TimeDelta) -> Self {
        let total = (self.secs as i128) * NANOS_PER_SEC_I128 + (self.nanos as i128) - rhs.nanos;
        Self {
            secs: total.div_euclid(NANOS_PER_SEC_I128) as i64,
            nanos: total.rem_euclid(NANOS_PER_SEC_I128) as u32,
        }
    }
}

impl Sub<UtcTimestamp> for UtcTimestamp {
    type Output = TimeDelta;

    #[inline]
    fn sub(self, rhs: UtcTimestamp) -> TimeDelta {
        self.signed_duration_since(rhs)
    }
}

impl fmt::Display for UtcTimestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_iso_z())
    }
}

impl Serialize for UtcTimestamp {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_iso_z())
    }
}

impl<'de> Deserialize<'de> for UtcTimestamp {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        parse_rfc3339(&s).ok_or_else(|| serde::de::Error::custom("invalid RFC3339 UTC timestamp"))
    }
}

#[inline]
fn parse_u32_ascii(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() {
        return None;
    }
    let mut val = 0u32;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
    }
    Some(val)
}

#[inline]
fn parse_frac_nanos(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() {
        return None;
    }
    let mut nanos = 0u32;
    let mut pow = 100_000_000u32;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        if pow > 0 {
            nanos += u32::from(b - b'0') * pow;
            pow /= 10;
        }
    }
    Some(nanos)
}

/// Strict zero-dependency RFC 3339 timestamp parser normalizing any offset (`Z`, `z`, `+HH:MM`, `-HH:MM`) to UTC.
#[must_use]
pub fn parse_rfc3339(raw: &str) -> Option<UtcTimestamp> {
    let b = raw.trim().as_bytes();
    if b.len() < 20 {
        return None;
    }
    if b[4] != b'-'
        || b[7] != b'-'
        || (b[10] != b'T' && b[10] != b't' && b[10] != b' ')
        || b[13] != b':'
        || b[16] != b':'
    {
        return None;
    }
    let y = parse_u32_ascii(&b[0..4])? as i32;
    let m = parse_u32_ascii(&b[5..7])?;
    let d = parse_u32_ascii(&b[8..10])?;
    let hh = parse_u32_ascii(&b[11..13])?;
    let mm = parse_u32_ascii(&b[14..16])?;
    let ss = parse_u32_ascii(&b[17..19])?;

    let mut idx = 19usize;
    let mut nanos = 0u32;
    if b.get(idx) == Some(&b'.') {
        idx += 1;
        let fstart = idx;
        while idx < b.len() && b[idx].is_ascii_digit() {
            idx += 1;
        }
        if idx == fstart {
            return None;
        }
        nanos = parse_frac_nanos(&b[fstart..idx])?;
    }

    let tz_rest = b.get(idx..)?;
    let offset_secs: i64 = if tz_rest == b"Z" || tz_rest == b"z" {
        0
    } else if tz_rest.len() == 6 && (tz_rest[0] == b'+' || tz_rest[0] == b'-') && tz_rest[3] == b':'
    {
        let oh = parse_u32_ascii(&tz_rest[1..3])?;
        let om = parse_u32_ascii(&tz_rest[4..6])?;
        if oh > 23 || om > 59 {
            return None;
        }
        let mag = (oh as i64) * SECS_PER_HOUR + (om as i64) * SECS_PER_MIN;
        if tz_rest[0] == b'-' {
            -mag
        } else {
            mag
        }
    } else {
        return None;
    };

    let utc_base = CivilDate::from_ymd_opt(y, m, d)?.and_hms_utc(hh, mm, ss, nanos)?;
    Some(UtcTimestamp {
        secs: utc_base.secs.saturating_sub(offset_secs),
        nanos: utc_base.nanos,
    })
}

/// Format local civil components (e.g., from Win32 `VariantTimeToSystemTime`) with bias into RFC 3339.
#[must_use]
pub fn format_local_rfc3339_from_civil(
    year: i32,
    month: u32,
    day: u32,
    hour: u32,
    minute: u32,
    second: u32,
    offset_minutes: i32,
) -> Option<String> {
    let cdt = CivilDate::from_ymd_opt(year, month, day)?.and_hms_opt(hour, minute, second)?;
    Some(
        OffsetDateTime {
            civil: cdt,
            offset_minutes,
        }
        .to_rfc3339(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_days_round_trip_leap_century_and_negative_epochs() {
        for (y, m, d, expected_days) in [
            (1970, 1, 1, 0),
            (1969, 12, 31, -1),
            (1601, 1, 1, -134_774),
            (2000, 2, 29, 11_016),
            (2024, 2, 29, 19_782),
            (2026, 12, 12, 20_799),
        ] {
            let days = days_from_civil(y, m, d);
            assert_eq!(days, expected_days, "days mismatch for {y}-{m}-{d}");
            assert_eq!(civil_from_days(days), (y, m as u8, d as u8));
        }
        assert!(CivilDate::from_ymd_opt(1900, 2, 29).is_none());
        assert!(CivilDate::from_ymd_opt(2000, 2, 29).is_some());
        assert!(CivilDate::from_ymd_opt(2025, 2, 29).is_none());
        assert_eq!(
            CivilDate::from_ymd_opt(1970, 1, 1).map(|d| d.weekday()),
            Some(Weekday::Thu)
        );
    }

    #[test]
    fn rfc3339_offsets_formatters_and_system_time_round_trip() {
        let ts = parse_rfc3339("2026-12-12T08:30:15.125+09:00");
        assert!(ts.is_some());
        if let Some(t) = ts {
            assert_eq!(t.to_iso_z(), "2026-12-11T23:30:15Z");
            assert_eq!(t.to_iso_millis_z(), "2026-12-11T23:30:15.125Z");
            assert_eq!(t.to_compact_iso(), "20261211T233015Z");
            assert_eq!(t.to_compact_14(), "20261211233015");
            assert_eq!(t.to_ymd(), "2026-12-11");
            assert_eq!(t.to_ym(), "2026-12");
            assert_eq!(t.to_compact_ymd(), "20261211");
            assert_eq!(t.to_hms(), "23:30:15");
            assert_eq!(t.to_space_hms(), "2026-12-11 23:30:15");
            assert_eq!(t.to_space_hm(), "2026-12-11 23:30");
            assert_eq!(t.to_hour_key(), "2026-12-11T23");
            let off = t.with_offset_minutes(540);
            assert_eq!(
                off.map(|o| o.to_rfc3339()).as_deref(),
                Some("2026-12-12T08:30:15+09:00")
            );
            let st: SystemTime = t.into();
            let back = UtcTimestamp::from(st);
            assert_eq!(back, t);
        }
        assert!(parse_rfc3339("2026-02-29T00:00:00Z").is_none());
        assert!(parse_rfc3339("2026-12-12T25:00:00Z").is_none());
    }
}
