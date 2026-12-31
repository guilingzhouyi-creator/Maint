//! Zero-heap Gregorian ISO-8601 + offline dynamic timezone conversion and minimal 48 B SNTPv4
//! wire contract (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap, zero float).

use crate::clock_abi::{CLOCK_MAX_TZ_OFFSET_MINS, CLOCK_MIN_TZ_OFFSET_MINS, clamp_i16};
use crate::error::KernelErrorCode;

/// Fixed minimal SNTPv4 wire packet length (`48 B`, zero OS/host metadata leakage).
pub const SNTP_MINIMAL_PACKET_BYTES: usize = 48;
/// Seconds between NTP epoch (`1900-01-01T00:00:00Z`) and Unix epoch (`1970-01-01T00:00:00Z`).
pub const SNTP_UNIX_EPOCH_DELTA_SECS: u64 = 2_208_988_800;

/// Broken-down Gregorian civil datetime with explicit UTC offset in minutes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CivilDateTime {
    pub year: u16,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
    pub tz_offset_mins: i16,
}

impl CivilDateTime {
    /// Format as strict ISO-8601 (`YYYY-MM-DDTHH:MM:SSZ` when offset==0, else `±HH:MM`).
    #[must_use]
    pub const fn format_iso8601(&self) -> ([u8; 25], usize) {
        let mut out = [b'0'; 25];
        put_dec4(&mut out, 0, self.year);
        out[4] = b'-';
        put_dec2(&mut out, 5, self.month);
        out[7] = b'-';
        put_dec2(&mut out, 8, self.day);
        out[10] = b'T';
        put_dec2(&mut out, 11, self.hour);
        out[13] = b':';
        put_dec2(&mut out, 14, self.minute);
        out[16] = b':';
        put_dec2(&mut out, 17, self.second);
        if self.tz_offset_mins == 0 {
            out[19] = b'Z';
            return (out, 20);
        }
        let abs = self.tz_offset_mins.unsigned_abs();
        out[19] = if self.tz_offset_mins >= 0 { b'+' } else { b'-' };
        put_dec2(&mut out, 20, (abs / 60) as u8);
        out[22] = b':';
        put_dec2(&mut out, 23, (abs % 60) as u8);
        (out, 25)
    }
}

/// Convert Gregorian UTC civil date/time (`1970..=9999`) to Unix epoch seconds (Howard Hinnant).
#[must_use]
pub const fn civil_to_unix_secs(
    year: u16,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
) -> Option<u64> {
    if year < 1970
        || year > 9999
        || month < 1
        || month > 12
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    if day < 1 || day > days_in_month(year, month) {
        return None;
    }
    let y = if month <= 2 {
        (year as i64) - 1
    } else {
        year as i64
    };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400) as u64;
    let mp = if month > 2 {
        (month - 3) as u64
    } else {
        (month + 9) as u64
    };
    let doy = (153 * mp + 2) / 5 + (day as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + (doe as i64) - 719_468;
    if days < 0 {
        return None;
    }
    Some((days as u64) * 86_400 + (hour as u64) * 3_600 + (minute as u64) * 60 + (second as u64))
}

/// Convert Unix epoch seconds + dynamic `tz_offset_mins` into [`CivilDateTime`] (offline O(1)).
#[must_use]
pub const fn unix_secs_to_civil(unix_secs: u64, tz_offset_mins: i16) -> CivilDateTime {
    const MAX_UNIX_YEAR_9999: u64 = 253_402_300_799;
    let clamped_secs = if unix_secs > MAX_UNIX_YEAR_9999 {
        MAX_UNIX_YEAR_9999
    } else {
        unix_secs
    };
    let tz = clamp_i16(
        tz_offset_mins,
        CLOCK_MIN_TZ_OFFSET_MINS,
        CLOCK_MAX_TZ_OFFSET_MINS,
    );
    let shifted = (clamped_secs as i64).saturating_add((tz as i64) * 60);
    let days = shifted.div_euclid(86_400);
    let rem = shifted.rem_euclid(86_400) as u64;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y0 = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u8;
    let m = if mp < 10 {
        (mp + 3) as u8
    } else {
        (mp - 9) as u8
    };
    let y = if m <= 2 { y0 + 1 } else { y0 };
    let clamped_y = if y < 1970 {
        1970
    } else if y > 9999 {
        9999
    } else {
        y as u16
    };
    CivilDateTime {
        year: clamped_y,
        month: m,
        day: d,
        hour: (rem / 3_600) as u8,
        minute: ((rem % 3_600) / 60) as u8,
        second: (rem % 60) as u8,
        tz_offset_mins: tz,
    }
}

/// Parse strict timezone offset strings (`UTC`, `Z`, `+08:00`, `-05:00`, `+05:30`, `+8`, `-5`).
#[must_use]
pub const fn parse_tz_offset_mins(raw: &[u8]) -> Option<i16> {
    if raw.is_empty() {
        return None;
    }
    if (raw.len() == 1 && (raw[0] == b'Z' || raw[0] == b'z'))
        || (raw.len() == 3
            && (raw[0] | 0x20) == b'u'
            && (raw[1] | 0x20) == b't'
            && (raw[2] | 0x20) == b'c')
    {
        return Some(0);
    }
    let sign: i16 = match raw[0] {
        b'+' => 1,
        b'-' => -1,
        _ => return None,
    };
    let rest = raw.split_at(1).1;
    let (h, m) = match rest.len() {
        1 => {
            let Some(hh) = parse_digit(rest[0]) else {
                return None;
            };
            (hh, 0)
        }
        2 => {
            let Some(hh) = parse_2digits(rest[0], rest[1]) else {
                return None;
            };
            (hh, 0)
        }
        4 => {
            let Some(hh) = parse_2digits(rest[0], rest[1]) else {
                return None;
            };
            let Some(mm) = parse_2digits(rest[2], rest[3]) else {
                return None;
            };
            (hh, mm)
        }
        5 if rest[2] == b':' => {
            let Some(hh) = parse_2digits(rest[0], rest[1]) else {
                return None;
            };
            let Some(mm) = parse_2digits(rest[3], rest[4]) else {
                return None;
            };
            (hh, mm)
        }
        _ => return None,
    };
    if m >= 60 || h > 14 {
        return None;
    }
    let total = sign * ((h as i16) * 60 + (m as i16));
    if total < CLOCK_MIN_TZ_OFFSET_MINS || total > CLOCK_MAX_TZ_OFFSET_MINS {
        return None;
    }
    Some(total)
}

/// Decoded authoritative SNTPv4 server reply sample (`48 B` wire payload).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SntpReplySample {
    pub stratum: u8,
    pub tx_utc_secs: u64,
    pub tx_subsec_us: u32,
    pub root_dispersion_ms: u32,
}

/// Minimal zero-metadata 48 B SNTPv4 wire codec (`LI=0, VN=4, Mode=3`).
pub struct SntpMinimalPacket;

impl SntpMinimalPacket {
    /// Encode a strictly minimal 48 B SNTPv4 request carrying ONLY `transmit_nonce` (0 metadata).
    #[must_use]
    pub const fn encode_client_request(transmit_nonce: u64) -> [u8; SNTP_MINIMAL_PACKET_BYTES] {
        let mut pkt = [0u8; SNTP_MINIMAL_PACKET_BYTES];
        pkt[0] = (4 << 3) | 3;
        let nb = transmit_nonce.to_be_bytes();
        let mut i = 0usize;
        while i < 8 {
            pkt[40 + i] = nb[i];
            i += 1;
        }
        pkt
    }

    /// Strictly validate and decode a 48 B SNTPv4 server reply matching `expected_nonce`.
    pub const fn decode_server_reply(
        raw: &[u8],
        expected_nonce: u64,
    ) -> Result<SntpReplySample, KernelErrorCode> {
        if raw.len() != SNTP_MINIMAL_PACKET_BYTES || expected_nonce == 0 {
            return Err(KernelErrorCode::InvalidLength);
        }
        let li = (raw[0] >> 6) & 0x3;
        let vn = (raw[0] >> 3) & 0x7;
        let mode = raw[0] & 0x7;
        let stratum = raw[1];
        if li == 3 || vn < 3 || vn > 4 || mode != 4 || stratum == 0 || stratum > 15 {
            return Err(KernelErrorCode::InvalidField);
        }
        let orig_nonce = u64::from_be_bytes([
            raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
        ]);
        if orig_nonce != expected_nonce {
            return Err(KernelErrorCode::PermissionDenied);
        }
        let root_disp_raw = u32::from_be_bytes([raw[8], raw[9], raw[10], raw[11]]);
        let root_dispersion_ms = ((root_disp_raw as u64) * 1_000) >> 16;
        let tx_ntp_secs = u32::from_be_bytes([raw[40], raw[41], raw[42], raw[43]]) as u64;
        let tx_ntp_frac = u32::from_be_bytes([raw[44], raw[45], raw[46], raw[47]]) as u64;
        if tx_ntp_secs < SNTP_UNIX_EPOCH_DELTA_SECS {
            return Err(KernelErrorCode::InvalidField);
        }
        let tx_utc_secs = tx_ntp_secs - SNTP_UNIX_EPOCH_DELTA_SECS;
        let tx_subsec_us = ((tx_ntp_frac * 1_000_000) >> 32) as u32;
        Ok(SntpReplySample {
            stratum,
            tx_utc_secs,
            tx_subsec_us,
            root_dispersion_ms: root_dispersion_ms as u32,
        })
    }
}

/// Event-driven minimal transport boundary for `os-svc-time` <-> `drv.net` (M18-B).
pub trait TimeSyncTransportPort {
    /// Returns `true` when the isolated network driver reports link + route online.
    fn is_link_online(&self) -> bool;
    /// Transmit one strictly minimal 48 B SNTPv4 UTC request frame (never periodic).
    fn send_sntp_request(
        &mut self,
        frame: &[u8; SNTP_MINIMAL_PACKET_BYTES],
    ) -> Result<(), KernelErrorCode>;
    /// Non-blocking poll for one 48 B SNTPv4 reply frame (`Ok(true)` if received).
    fn poll_sntp_reply(
        &mut self,
        out: &mut [u8; SNTP_MINIMAL_PACKET_BYTES],
    ) -> Result<bool, KernelErrorCode>;
}

const fn is_leap_year(year: u16) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

const fn days_in_month(year: u16, month: u8) -> u8 {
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

const fn parse_digit(b: u8) -> Option<u8> {
    if b >= b'0' && b <= b'9' {
        Some(b - b'0')
    } else {
        None
    }
}

const fn parse_2digits(hi: u8, lo: u8) -> Option<u8> {
    let Some(a) = parse_digit(hi) else {
        return None;
    };
    let Some(b) = parse_digit(lo) else {
        return None;
    };
    Some(a * 10 + b)
}

const fn put_dec2(dst: &mut [u8], off: usize, v: u8) {
    dst[off] = b'0' + (v / 10) % 10;
    dst[off + 1] = b'0' + (v % 10);
}

const fn put_dec4(dst: &mut [u8], off: usize, v: u16) {
    dst[off] = b'0' + ((v / 1000) % 10) as u8;
    dst[off + 1] = b'0' + ((v / 100) % 10) as u8;
    dst[off + 2] = b'0' + ((v / 10) % 10) as u8;
    dst[off + 3] = b'0' + (v % 10) as u8;
}
