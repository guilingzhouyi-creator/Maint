//! Zero-heap Gregorian ISO-8601 + offline dynamic timezone conversion and minimal 48 B SNTPv4
//! wire contract (`#![no_std]`, `#![forbid(unsafe_code)]`, zero heap, zero float).

use crate::clock_abi::{CLOCK_MAX_TZ_OFFSET_MINS, CLOCK_MIN_TZ_OFFSET_MINS, clamp_i16};
use crate::error::KernelErrorCode;

/// Fixed minimal SNTPv4 wire packet length (`48 B`, zero OS/host metadata leakage).
pub const SNTP_MINIMAL_PACKET_BYTES: usize = 48;
/// Canonical IANA UDP port for SNTPv4 (`123`).
pub const SNTP_UDP_PORT: u16 = 123;
/// Exact IPv4 (20 B) + UDP (8 B) + minimal SNTPv4 (48 B) datagram size (`76 B`).
pub const SNTP_IPV4_UDP_FRAME_BYTES: usize = 20 + 8 + SNTP_MINIMAL_PACKET_BYTES;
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

/// Strictly bounded IPv4/UDP endpoint binding for isolated one-shot SNTPv4 wire framing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SntpUdpEndpoint {
    pub local_ipv4: [u8; 4],
    pub server_ipv4: [u8; 4],
    pub local_port: u16,
}

impl SntpUdpEndpoint {
    #[inline]
    const fn is_valid_unicast_ipv4(ip: [u8; 4]) -> bool {
        let all_zero = (ip[0] | ip[1] | ip[2] | ip[3]) == 0;
        let all_ones = (ip[0] & ip[1] & ip[2] & ip[3]) == 0xFF;
        let multicast = (ip[0] & 0xF0) == 0xE0;
        !all_zero && !all_ones && !multicast
    }

    #[inline]
    #[must_use]
    pub const fn is_valid(&self) -> bool {
        self.local_port != 0
            && Self::is_valid_unicast_ipv4(self.local_ipv4)
            && Self::is_valid_unicast_ipv4(self.server_ipv4)
    }
}

/// Zero-heap IPv4 (20 B) + UDP (8 B) + minimal SNTPv4 (48 B) datagram codec (`76 B` exact).
pub struct SntpUdpFrame;

impl SntpUdpFrame {
    /// Encode a strictly bounded 76 B IPv4/UDP/SNTPv4 single-shot request with RFC 791/768 checksums.
    pub const fn encode_ipv4_udp_request(
        ep: &SntpUdpEndpoint,
        transmit_nonce: u64,
    ) -> Result<[u8; SNTP_IPV4_UDP_FRAME_BYTES], KernelErrorCode> {
        if !ep.is_valid() || transmit_nonce == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let sntp = SntpMinimalPacket::encode_client_request(transmit_nonce);
        let mut frame = [0u8; SNTP_IPV4_UDP_FRAME_BYTES];
        // IPv4 header (20 B, IHL=5, Total=76, DF=1, TTL=64, Proto=17 UDP).
        frame[0] = 0x45;
        frame[2] = ((SNTP_IPV4_UDP_FRAME_BYTES as u16) >> 8) as u8;
        frame[3] = (SNTP_IPV4_UDP_FRAME_BYTES as u16) as u8;
        frame[6] = 0x40;
        frame[8] = 64;
        frame[9] = 17;
        frame[12] = ep.local_ipv4[0];
        frame[13] = ep.local_ipv4[1];
        frame[14] = ep.local_ipv4[2];
        frame[15] = ep.local_ipv4[3];
        frame[16] = ep.server_ipv4[0];
        frame[17] = ep.server_ipv4[1];
        frame[18] = ep.server_ipv4[2];
        frame[19] = ep.server_ipv4[3];
        let ip_csum = ipv4_checksum_20(&frame);
        frame[10] = (ip_csum >> 8) as u8;
        frame[11] = ip_csum as u8;

        // UDP header (8 B, src=local_port, dst=123, len=56) + 48 B SNTP payload.
        let udp_len = (8 + SNTP_MINIMAL_PACKET_BYTES) as u16;
        frame[20] = (ep.local_port >> 8) as u8;
        frame[21] = ep.local_port as u8;
        frame[22] = (SNTP_UDP_PORT >> 8) as u8;
        frame[23] = SNTP_UDP_PORT as u8;
        frame[24] = (udp_len >> 8) as u8;
        frame[25] = udp_len as u8;
        let mut i = 0usize;
        while i < SNTP_MINIMAL_PACKET_BYTES {
            frame[28 + i] = sntp[i];
            i += 1;
        }
        let udp_csum =
            udp_ipv4_checksum(ep.local_ipv4, ep.server_ipv4, &frame, 20, udp_len as usize);
        frame[26] = (udp_csum >> 8) as u8;
        frame[27] = udp_csum as u8;
        Ok(frame)
    }

    /// Verify IPv4/UDP headers, checksums, and endpoint binding, extracting the 48 B SNTP payload.
    pub const fn extract_verified_sntp_payload(
        raw: &[u8],
        ep: &SntpUdpEndpoint,
    ) -> Result<[u8; SNTP_MINIMAL_PACKET_BYTES], KernelErrorCode> {
        if !ep.is_valid() || raw.len() < SNTP_IPV4_UDP_FRAME_BYTES {
            return Err(KernelErrorCode::InvalidLength);
        }
        if (raw[0] >> 4) != 4 {
            return Err(KernelErrorCode::InvalidField);
        }
        let ihl_bytes = ((raw[0] & 0x0F) as usize) * 4;
        if ihl_bytes < 20 || ihl_bytes + 8 + SNTP_MINIMAL_PACKET_BYTES > raw.len() {
            return Err(KernelErrorCode::InvalidLength);
        }
        let total_len = u16::from_be_bytes([raw[2], raw[3]]) as usize;
        let frag = u16::from_be_bytes([raw[6], raw[7]]);
        if total_len != ihl_bytes + 8 + SNTP_MINIMAL_PACKET_BYTES
            || total_len > raw.len()
            || (frag & 0xBFFF) != 0
            || raw[9] != 17
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if ipv4_checksum_slice(raw, ihl_bytes) != 0 {
            return Err(KernelErrorCode::InternalCorruption);
        }
        if raw[12] != ep.server_ipv4[0]
            || raw[13] != ep.server_ipv4[1]
            || raw[14] != ep.server_ipv4[2]
            || raw[15] != ep.server_ipv4[3]
            || raw[16] != ep.local_ipv4[0]
            || raw[17] != ep.local_ipv4[1]
            || raw[18] != ep.local_ipv4[2]
            || raw[19] != ep.local_ipv4[3]
        {
            return Err(KernelErrorCode::PermissionDenied);
        }
        let src_port = u16::from_be_bytes([raw[ihl_bytes], raw[ihl_bytes + 1]]);
        let dst_port = u16::from_be_bytes([raw[ihl_bytes + 2], raw[ihl_bytes + 3]]);
        let udp_len = u16::from_be_bytes([raw[ihl_bytes + 4], raw[ihl_bytes + 5]]) as usize;
        let udp_csum_hdr = u16::from_be_bytes([raw[ihl_bytes + 6], raw[ihl_bytes + 7]]);
        if src_port != SNTP_UDP_PORT
            || dst_port != ep.local_port
            || udp_len != 8 + SNTP_MINIMAL_PACKET_BYTES
            || ihl_bytes + udp_len > total_len
        {
            return Err(KernelErrorCode::PermissionDenied);
        }
        if udp_csum_hdr == 0
            || udp_ipv4_checksum_verify(ep.server_ipv4, ep.local_ipv4, raw, ihl_bytes, udp_len) != 0
        {
            return Err(KernelErrorCode::InternalCorruption);
        }
        let mut sntp = [0u8; SNTP_MINIMAL_PACKET_BYTES];
        let base = ihl_bytes + 8;
        let mut i = 0usize;
        while i < SNTP_MINIMAL_PACKET_BYTES {
            sntp[i] = raw[base + i];
            i += 1;
        }
        Ok(sntp)
    }

    /// Strictly verify IPv4 header, RFC 791/768 checksums, endpoint binding, and decode 48 B SNTPv4 reply.
    pub const fn decode_ipv4_udp_reply(
        raw: &[u8],
        ep: &SntpUdpEndpoint,
        expected_nonce: u64,
    ) -> Result<SntpReplySample, KernelErrorCode> {
        let sntp = match Self::extract_verified_sntp_payload(raw, ep) {
            Ok(p) => p,
            Err(e) => return Err(e),
        };
        SntpMinimalPacket::decode_server_reply(&sntp, expected_nonce)
    }
}

const fn fold_ones_complement(mut sum: u32) -> u16 {
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

const fn sum_be16_range(buf: &[u8], start: usize, len: usize) -> u32 {
    let mut sum = 0u32;
    let mut i = 0usize;
    while i + 1 < len {
        sum += u16::from_be_bytes([buf[start + i], buf[start + i + 1]]) as u32;
        i += 2;
    }
    if i < len {
        sum += (buf[start + i] as u32) << 8;
    }
    sum
}

const fn ipv4_checksum_20(frame: &[u8; SNTP_IPV4_UDP_FRAME_BYTES]) -> u16 {
    fold_ones_complement(sum_be16_range(frame, 0, 20))
}

const fn ipv4_checksum_slice(raw: &[u8], ihl_bytes: usize) -> u16 {
    fold_ones_complement(sum_be16_range(raw, 0, ihl_bytes))
}

const fn udp_pseudo_sum(src_ip: [u8; 4], dst_ip: [u8; 4], udp_len: usize) -> u32 {
    (u16::from_be_bytes([src_ip[0], src_ip[1]]) as u32)
        + (u16::from_be_bytes([src_ip[2], src_ip[3]]) as u32)
        + (u16::from_be_bytes([dst_ip[0], dst_ip[1]]) as u32)
        + (u16::from_be_bytes([dst_ip[2], dst_ip[3]]) as u32)
        + 17u32
        + (udp_len as u32)
}

const fn udp_ipv4_checksum(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    buf: &[u8],
    udp_off: usize,
    udp_len: usize,
) -> u16 {
    let c = fold_ones_complement(
        udp_pseudo_sum(src_ip, dst_ip, udp_len) + sum_be16_range(buf, udp_off, udp_len),
    );
    if c == 0 { 0xFFFF } else { c }
}

const fn udp_ipv4_checksum_verify(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    buf: &[u8],
    udp_off: usize,
    udp_len: usize,
) -> u16 {
    fold_ones_complement(
        udp_pseudo_sum(src_ip, dst_ip, udp_len) + sum_be16_range(buf, udp_off, udp_len),
    )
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

// ── Consolidated Submodule: `init_proc_abi` ─────────────────────────────────────
/// 128-byte CRC32C-sealed initial CPL3 user process handoff descriptor (`#![no_std]`, `#![forbid(unsafe_code)]`).
pub(crate) mod init_proc_abi {
    use crate::codec::{
        Crc32cHasher, is_all_zero, read_u16_le, read_u32_le, read_u64_le, write_bytes,
    };
    use crate::constants::{ABI_INIT_USER_MAGIC, ABI_PAGE_BYTES_U64, ABI_VERSION};
    use crate::error::KernelErrorCode;

    /// Flags for `InitUserProcessDesc::flags`.
    pub const INIT_USER_FLAG_SELFCHECK: u16 = 1 << 0;
    pub const INIT_USER_FLAG_INTERACTIVE: u16 = 1 << 1;
    pub const INIT_USER_FLAG_ALL: u16 = 0x0003;

    /// 128-byte sealed handoff descriptor pointing `os-kernel` to the measured CPL3 user ELF64
    /// binary (`\EFI\OS\SYSD.ELF` or `\EFI\OS\CONSOLE.ELF`) loaded and mapped by `os-boot-uefi`.
    #[repr(C, align(64))]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct InitUserProcessDesc {
        pub magic: u32,
        pub abi_version: u16,
        pub flags: u16,
        pub entry_vaddr: u64,
        pub stack_top_vaddr: u64,
        pub stack_guard_vaddr: u64,
        pub shm_portal_vaddr: u64,
        pub shm_portal_phys: u64,
        pub shm_total_bytes: u32,
        pub image_bytes: u32,
        pub domain_id: u32,
        pub reserved0: u32,
        pub image_sha256: [u8; 32],
        pub page_table_root_phys: u64,
        pub asid: u16,
        pub realm: u8,
        pub pid: u8,
        pub reserved1: [u32; 4],
        pub crc32c: u32,
    }

    const _: () = {
        assert!(core::mem::size_of::<InitUserProcessDesc>() == 128);
        assert!(core::mem::align_of::<InitUserProcessDesc>() == 64);
        assert!(core::mem::offset_of!(InitUserProcessDesc, image_sha256) == 64);
        assert!(core::mem::offset_of!(InitUserProcessDesc, crc32c) == 124);
    };

    impl InitUserProcessDesc {
        const fn compute_crc(&self) -> u32 {
            let mut h = Crc32cHasher::new();
            let w0 = [
                self.magic,
                (self.abi_version as u32) | ((self.flags as u32) << 16),
                self.entry_vaddr as u32,
                (self.entry_vaddr >> 32) as u32,
                self.stack_top_vaddr as u32,
                (self.stack_top_vaddr >> 32) as u32,
                self.stack_guard_vaddr as u32,
                (self.stack_guard_vaddr >> 32) as u32,
                self.shm_portal_vaddr as u32,
                (self.shm_portal_vaddr >> 32) as u32,
                self.shm_portal_phys as u32,
                (self.shm_portal_phys >> 32) as u32,
                self.shm_total_bytes,
                self.image_bytes,
                self.domain_id,
                self.reserved0,
            ];
            h.write_u32_words(&w0);
            h.write_bytes(&self.image_sha256);
            let w1 = [
                self.page_table_root_phys as u32,
                (self.page_table_root_phys >> 32) as u32,
                (self.asid as u32) | ((self.realm as u32) << 16) | ((self.pid as u32) << 24),
                self.reserved1[0],
                self.reserved1[1],
                self.reserved1[2],
                self.reserved1[3],
            ];
            h.write_u32_words(&w1);
            h.finish()
        }

        #[must_use]
        pub const fn seal(mut self) -> Self {
            self.magic = ABI_INIT_USER_MAGIC;
            self.abi_version = ABI_VERSION;
            self.crc32c = self.compute_crc();
            self
        }

        #[must_use]
        pub fn from_le_bytes(buf: &[u8; 128]) -> Self {
            let mut image_sha256 = [0u8; 32];
            let _ = write_bytes(&mut image_sha256, 0, &buf[64..96]);
            let mut reserved1 = [0u32; 4];
            for (i, slot) in reserved1.iter_mut().enumerate() {
                *slot = read_u32_le(buf, 108 + i * 4);
            }
            Self {
                magic: read_u32_le(buf, 0),
                abi_version: read_u16_le(buf, 4),
                flags: read_u16_le(buf, 6),
                entry_vaddr: read_u64_le(buf, 8),
                stack_top_vaddr: read_u64_le(buf, 16),
                stack_guard_vaddr: read_u64_le(buf, 24),
                shm_portal_vaddr: read_u64_le(buf, 32),
                shm_portal_phys: read_u64_le(buf, 40),
                shm_total_bytes: read_u32_le(buf, 48),
                image_bytes: read_u32_le(buf, 52),
                domain_id: read_u32_le(buf, 56),
                reserved0: read_u32_le(buf, 60),
                image_sha256,
                page_table_root_phys: read_u64_le(buf, 96),
                asid: read_u16_le(buf, 104),
                realm: buf[106],
                pid: buf[107],
                reserved1,
                crc32c: read_u32_le(buf, 124),
            }
        }

        #[cold]
        pub fn validate(&self) -> Result<(), KernelErrorCode> {
            if self.magic != ABI_INIT_USER_MAGIC {
                return Err(KernelErrorCode::InvalidMagic);
            }
            if self.abi_version != ABI_VERSION {
                return Err(KernelErrorCode::UnsupportedVersion);
            }
            if (self.flags & !INIT_USER_FLAG_ALL) != 0 {
                return Err(KernelErrorCode::UnknownFlag);
            }
            if self.reserved0 != 0 || self.reserved1.iter().any(|w| *w != 0) {
                return Err(KernelErrorCode::ReservedNonZero);
            }
            const LO: u64 = 0x0000_7FFF_FFFF_F000;
            let bad_addr = self.entry_vaddr == 0
                || self.entry_vaddr >= LO
                || self.stack_top_vaddr == 0
                || self.stack_top_vaddr >= LO
                || self.stack_guard_vaddr == 0
                || self.stack_guard_vaddr >= self.stack_top_vaddr
                || self.shm_portal_vaddr == 0
                || self.shm_portal_vaddr >= LO
                || self.shm_portal_phys == 0
                || !self.shm_portal_vaddr.is_multiple_of(ABI_PAGE_BYTES_U64)
                || !self.shm_portal_phys.is_multiple_of(ABI_PAGE_BYTES_U64);
            if bad_addr
                || self.shm_total_bytes < 4096
                || !self.shm_total_bytes.is_multiple_of(4096)
                || self.image_bytes == 0
                || self.domain_id == 0
                || is_all_zero(&self.image_sha256)
            {
                return Err(KernelErrorCode::InvalidField);
            }
            if self.compute_crc() != self.crc32c {
                return Err(KernelErrorCode::InvalidCrc);
            }
            Ok(())
        }
    }
}
