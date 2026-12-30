use super::civil::{parse_frac_nanos, parse_u32_ascii};
use super::{
    CivilDate, CivilDateTime, NANOS_PER_SEC, NANOS_PER_SEC_I128, OffsetDateTime, SECS_PER_DAY,
    SECS_PER_HOUR, SECS_PER_MIN, TimeDelta,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::ops::{Add, Sub};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Zero-dependency UTC timestamp (`secs` since Unix epoch + `nanos` subsecond).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct UtcTimestamp {
    pub(super) secs: i64,
    pub(super) nanos: u32,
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
    pub const fn to_unix_nanos(self) -> i128 {
        (self.secs as i128) * NANOS_PER_SEC_I128 + (self.nanos as i128)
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

    #[inline]
    #[must_use]
    pub fn format_iso_z_stack(self, out: &mut [u8; 20]) -> &str {
        let c = self.civil_utc();
        let y = c.date.year.clamp(0, 9999) as u16;
        out[0] = b'0' + ((y / 1000) % 10) as u8;
        out[1] = b'0' + ((y / 100) % 10) as u8;
        out[2] = b'0' + ((y / 10) % 10) as u8;
        out[3] = b'0' + (y % 10) as u8;
        out[4] = b'-';
        let mo = c.date.month.min(99);
        out[5] = b'0' + (mo / 10);
        out[6] = b'0' + (mo % 10);
        out[7] = b'-';
        let d = c.date.day.min(99);
        out[8] = b'0' + (d / 10);
        out[9] = b'0' + (d % 10);
        out[10] = b'T';
        let h = c.hour.min(99);
        out[11] = b'0' + (h / 10);
        out[12] = b'0' + (h % 10);
        out[13] = b':';
        let mi = c.minute.min(99);
        out[14] = b'0' + (mi / 10);
        out[15] = b'0' + (mi % 10);
        out[16] = b':';
        let s = c.second.min(99);
        out[17] = b'0' + (s / 10);
        out[18] = b'0' + (s % 10);
        out[19] = b'Z';
        std::str::from_utf8(out).unwrap_or("")
    }

    /// UTC event stamp with nine fractional digits. The clock determines actual
    /// resolution. As with format_iso_z_stack, the year is bounded to four digits.
    #[must_use]
    pub fn format_iso_nanos_z_stack(self, out: &mut [u8; 30]) -> &str {
        let mut seconds = [0; 20];
        let _ = self.format_iso_z_stack(&mut seconds);
        out[..19].copy_from_slice(&seconds[..19]);
        out[19] = b'.';
        let mut fraction = self.nanos;
        for digit in out[20..29].iter_mut().rev() {
            *digit = b'0' + (fraction % 10) as u8;
            fraction /= 10;
        }
        out[29] = b'Z';
        std::str::from_utf8(out).unwrap_or("")
    }

    #[must_use]
    pub fn to_iso_z(self) -> String {
        let c = self.civil_utc();
        if (0..=9999).contains(&c.date.year) {
            let mut buf = [0u8; 20];
            self.format_iso_z_stack(&mut buf).to_owned()
        } else {
            format!(
                "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
                c.date.year, c.date.month, c.date.day, c.hour, c.minute, c.second
            )
        }
    }

    #[inline]
    #[must_use]
    pub fn to_rfc3339(self) -> String {
        self.to_iso_z()
    }

    #[must_use]
    pub fn to_iso_millis_z(self) -> String {
        let c = self.civil_utc();
        let ms = c.nanos / 1_000_000;
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{ms:03}Z",
            c.date.year, c.date.month, c.date.day, c.hour, c.minute, c.second
        )
    }

    #[must_use]
    pub fn to_iso_no_z(self) -> String {
        let c = self.civil_utc();
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
            c.date.year, c.date.month, c.date.day, c.hour, c.minute, c.second
        )
    }

    #[must_use]
    pub fn to_compact_iso(self) -> String {
        let c = self.civil_utc();
        format!(
            "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
            c.date.year, c.date.month, c.date.day, c.hour, c.minute, c.second
        )
    }

    #[must_use]
    pub fn to_compact_14(self) -> String {
        let c = self.civil_utc();
        format!(
            "{:04}{:02}{:02}{:02}{:02}{:02}",
            c.date.year, c.date.month, c.date.day, c.hour, c.minute, c.second
        )
    }

    #[must_use]
    pub fn to_ymd(self) -> String {
        self.date_utc().to_ymd_string()
    }

    #[must_use]
    pub fn to_ym(self) -> String {
        let d = self.date_utc();
        format!("{:04}-{:02}", d.year, d.month)
    }

    #[must_use]
    pub fn to_compact_ymd(self) -> String {
        let d = self.date_utc();
        format!("{:04}{:02}{:02}", d.year, d.month, d.day)
    }

    #[must_use]
    pub fn to_date_z(self) -> String {
        let d = self.date_utc();
        format!("{:04}-{:02}-{:02}Z", d.year, d.month, d.day)
    }

    #[must_use]
    pub fn to_hms(self) -> String {
        let c = self.civil_utc();
        format!("{:02}:{:02}:{:02}", c.hour, c.minute, c.second)
    }

    #[must_use]
    pub fn to_space_hms(self) -> String {
        let c = self.civil_utc();
        format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            c.date.year, c.date.month, c.date.day, c.hour, c.minute, c.second
        )
    }

    #[must_use]
    pub fn to_space_hms_z(self) -> String {
        let c = self.civil_utc();
        format!(
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}Z",
            c.date.year, c.date.month, c.date.day, c.hour, c.minute, c.second
        )
    }

    #[must_use]
    pub fn to_space_hm(self) -> String {
        let c = self.civil_utc();
        format!(
            "{:04}-{:02}-{:02} {:02}:{:02}",
            c.date.year, c.date.month, c.date.day, c.hour, c.minute
        )
    }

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
        if (0..=9999).contains(&self.civil_utc().date.year) {
            let mut buf = [0u8; 20];
            f.write_str(self.format_iso_z_stack(&mut buf))
        } else {
            f.write_str(&self.to_iso_z())
        }
    }
}

impl Serialize for UtcTimestamp {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if (0..=9999).contains(&self.civil_utc().date.year) {
            let mut buf = [0u8; 20];
            serializer.serialize_str(self.format_iso_z_stack(&mut buf))
        } else {
            serializer.serialize_str(&self.to_iso_z())
        }
    }
}

impl<'de> Deserialize<'de> for UtcTimestamp {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        parse_rfc3339(&s).ok_or_else(|| serde::de::Error::custom("invalid RFC3339 UTC timestamp"))
    }
}

/// Strict zero-dependency RFC 3339 timestamp parser normalizing any offset (`Z`, `z`, `+HH:MM`, `-HH:MM`) to UTC.
#[must_use]
pub fn parse_rfc3339(raw: &str) -> Option<UtcTimestamp> {
    let b = raw.trim_ascii().as_bytes();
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
        if tz_rest[0] == b'-' { -mag } else { mag }
    } else {
        return None;
    };

    let utc_base = CivilDate::from_ymd_opt(y, m, d)?.and_hms_utc(hh, mm, ss, nanos)?;
    Some(UtcTimestamp {
        secs: utc_base.secs.saturating_sub(offset_secs),
        nanos: utc_base.nanos,
    })
}

/// Format local civil components with bias into RFC 3339.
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
