use chrono::{DateTime, Utc};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::VecDeque;

pub const BYTES_PER_KIB_U64: u64 = 1_024;
pub const BYTES_PER_MIB_U64: u64 = 1_048_576;
pub const BYTES_PER_GIB_U64: u64 = 1_073_741_824;
pub const BYTES_PER_KIB: f64 = 1_024.0;
pub const BYTES_PER_MIB: f64 = 1_048_576.0;
pub const BYTES_PER_GIB: f64 = 1_073_741_824.0;
pub const SECS_PER_HOUR_F64: f64 = 3_600.0;
pub const SECS_PER_DAY_U64: u64 = 86_400;
pub const SECS_PER_DAY_I64: i64 = 86_400;
pub const SECS_PER_DAY_F64: f64 = 86_400.0;
/// Seconds between Windows FILETIME epoch (1601-01-01) and Unix epoch (1970-01-01).
pub const UNIX_EPOCH_IN_FILETIME_SECS: i64 = 11_644_473_600;
/// 100-nanosecond ticks per second for Win32 `FILETIME`.
pub const FILETIME_TICKS_PER_SEC: u64 = 10_000_000;

/// Convert a signed Unix epoch second timestamp into Windows `FILETIME` (100ns ticks since 1601-01-01).
#[inline]
#[must_use]
pub fn unix_secs_to_filetime_100ns(unix_secs: i64) -> u64 {
    u64::try_from(unix_secs.saturating_add(UNIX_EPOCH_IN_FILETIME_SECS))
        .unwrap_or(0)
        .saturating_mul(FILETIME_TICKS_PER_SEC)
}

/// Format a UTC timestamp as compact ISO-8601 (`YYYY-MM-DDTHH:MM:SSZ`).
#[inline]
#[must_use]
pub fn format_utc_iso(dt: DateTime<Utc>) -> String {
    dt.format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

/// Return current UTC timestamp formatted as compact ISO-8601 (`YYYY-MM-DDTHH:MM:SSZ`).
#[inline]
#[must_use]
pub fn now_iso_utc() -> String {
    format_utc_iso(Utc::now())
}

/// Zero-allocation ASCII `8-4-4-4-12` UUID/GUID validator shared across cleaners and session scanners.
#[inline]
#[must_use]
pub fn is_ascii_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 36 {
        return false;
    }
    b.iter().enumerate().all(|(i, &ch)| match i {
        8 | 13 | 18 | 23 => ch == b'-',
        _ => ch.is_ascii_hexdigit(),
    })
}

/// Strip a trailing ASCII case-insensitive `.exe` suffix from a process/binary name without allocating.
#[inline]
#[must_use]
pub fn strip_exe_suffix(name: &str) -> &str {
    let b = name.as_bytes();
    if b.len() >= 4 && b[b.len() - 4..].eq_ignore_ascii_case(b".exe") {
        &name[..name.len() - 4]
    } else {
        name
    }
}

/// Deterministic scalar rounding helper shared across all telemetry, chart, and ledger crates.
#[inline]
#[must_use]
pub fn round_n(val: f64, digits: i32) -> f64 {
    if !val.is_finite() {
        return 0.0;
    }
    let f = 10f64.powi(digits);
    (val * f).round() / f
}

/// Convert raw byte count into rounded MiB (`digits` decimal places).
#[inline]
#[must_use]
pub fn bytes_to_mb(bytes: u64, digits: i32) -> f64 {
    round_n(bytes as f64 / BYTES_PER_MIB, digits)
}

/// Convert raw byte count into rounded GiB (`digits` decimal places).
#[inline]
#[must_use]
pub fn bytes_to_gb(bytes: u64, digits: i32) -> f64 {
    round_n(bytes as f64 / BYTES_PER_GIB, digits)
}

/// Linear-interpolated quantile using O(N) Quickselect.
#[must_use]
pub fn quantile(values: &[f64], q: f64) -> Option<f64> {
    if values.is_empty() {
        return None;
    }
    let mut buf = values.to_vec();
    if buf.len() == 1 {
        return Some(round_n(buf[0], 2));
    }
    let clamped = q.clamp(0.0, 1.0);
    let pos = (buf.len() - 1) as f64 * clamped;
    let lo = pos.floor() as usize;
    let hi = pos.ceil() as usize;
    let (_, lo_ref, right) = buf.select_nth_unstable_by(lo, f64::total_cmp);
    let lo_val = *lo_ref;
    if lo == hi {
        return Some(round_n(lo_val, 2));
    }
    let hi_val = right
        .iter()
        .copied()
        .min_by(f64::total_cmp)
        .unwrap_or(lo_val);
    let frac = pos - lo as f64;
    let interp = lo_val + frac * (hi_val - lo_val);
    Some(round_n(interp, 2))
}

/// Format integer with ASCII thousands separators (`1,234,567`).
#[must_use]
pub fn fmt_commas_u64(n: u64) -> String {
    let s = n.to_string();
    let len = s.len();
    if len <= 3 {
        return s;
    }
    let mut out = String::with_capacity(len + len / 3);
    for (idx, ch) in s.chars().enumerate() {
        if idx > 0 && (len - idx).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

/// Format signed numeric currency (`1,234.56`) without external locale crate.
#[must_use]
pub fn fmt_commas_usd(val: f64) -> String {
    let neg = val < 0.0;
    let abs_s = format!("{:.2}", val.abs());
    let (int_p, frac_p) = abs_s.split_once('.').unwrap_or((&abs_s, "00"));
    let int_val = int_p.parse::<u64>().unwrap_or(0);
    let prefix = if neg { "-" } else { "" };
    format!("{prefix}{}.{frac_p}", fmt_commas_u64(int_val))
}

/// Non-inlined unstable `f64::total_cmp` slice sorter eliminating DriftSort stable-sort monomorph bloat (~800 KiB).
#[inline(never)]
pub fn sort_f64_by_total(slice: &mut [f64], descending: bool) {
    if descending {
        slice.sort_unstable_by(|a, b| b.total_cmp(a));
    } else {
        slice.sort_unstable_by(f64::total_cmp);
    }
}

/// Non-inlined unstable key-based float sorter for audit/report structs.
#[inline(never)]
pub fn sort_by_f64_key<T>(slice: &mut [T], descending: bool, mut key: impl FnMut(&T) -> f64) {
    if descending {
        slice.sort_unstable_by(|a, b| key(b).total_cmp(&key(a)));
    } else {
        slice.sort_unstable_by(|a, b| key(a).total_cmp(&key(b)));
    }
}

#[inline]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Lossy UTF-8 URL/URI percent-decoder shared between cleanup path normalization and session parsers.
#[must_use]
pub fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Streaming single-pass numeric accumulator avoiding magic `9999.0` sentinels.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct RunningStats {
    pub count: usize,
    pub sum: f64,
    pub min: Option<f64>,
    pub max: Option<f64>,
}

impl RunningStats {
    /// Record a finite sample (ignoring `NaN`/infinite values).
    #[inline]
    pub fn record(&mut self, val: f64) {
        if !val.is_finite() {
            return;
        }
        self.count += 1;
        self.sum += val;
        self.min = Some(self.min.map_or(val, |m| m.min(val)));
        self.max = Some(self.max.map_or(val, |m| m.max(val)));
    }

    #[inline]
    #[must_use]
    pub fn mean(&self) -> f64 {
        if self.count == 0 {
            0.0
        } else {
            self.sum / (self.count as f64)
        }
    }
}

/// Fixed-capacity chronological ring buffer preserving JSON array serialization without `drain(0..)` shifts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundedRing<T, const N: usize> {
    buf: VecDeque<T>,
}

impl<T, const N: usize> Default for BoundedRing<T, N> {
    fn default() -> Self {
        Self {
            buf: VecDeque::with_capacity(N),
        }
    }
}

impl<T, const N: usize> BoundedRing<T, N> {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[inline]
    pub fn push(&mut self, item: T) {
        if N == 0 {
            return;
        }
        if self.buf.len() >= N {
            self.buf.pop_front();
        }
        self.buf.push_back(item);
    }

    #[inline]
    #[must_use]
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    #[inline]
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    #[inline]
    pub fn iter(&self) -> std::collections::vec_deque::Iter<'_, T> {
        self.buf.iter()
    }

    #[inline]
    #[must_use]
    pub fn front(&self) -> Option<&T> {
        self.buf.front()
    }

    #[inline]
    #[must_use]
    pub fn back(&self) -> Option<&T> {
        self.buf.back()
    }
}

impl<T: Serialize, const N: usize> Serialize for BoundedRing<T, N> {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        serializer.collect_seq(self.buf.iter())
    }
}

impl<'de, T: Deserialize<'de>, const N: usize> Deserialize<'de> for BoundedRing<T, N> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let vec = Vec::<T>::deserialize(deserializer)?;
        let mut ring = Self::new();
        let skip = if N == 0 {
            vec.len()
        } else {
            vec.len().saturating_sub(N)
        };
        for item in vec.into_iter().skip(skip) {
            ring.push(item);
        }
        Ok(ring)
    }
}

/// Bounded streaming top-`K` selector maintaining items in descending order by `cmp` without sorting all `N` elements.
#[derive(Debug, Clone)]
pub struct BoundedTopK<T> {
    cap: usize,
    items: Vec<T>,
}

impl<T> BoundedTopK<T> {
    #[must_use]
    pub fn new(cap: usize) -> Self {
        Self {
            cap,
            items: Vec::with_capacity(cap.min(256)),
        }
    }

    /// Insert `item` if it ranks ahead of current worst among top `cap` (`cmp(a, b) == Greater` means `a` ranks higher).
    #[inline]
    pub fn push_by(&mut self, item: T, mut cmp: impl FnMut(&T, &T) -> std::cmp::Ordering) {
        if self.cap == 0 {
            return;
        }
        if self.items.len() == self.cap {
            if let Some(last) = self.items.last() {
                if cmp(&item, last) != std::cmp::Ordering::Greater {
                    return;
                }
            }
            self.items.pop();
        }
        let pos = self
            .items
            .iter()
            .position(|existing| cmp(&item, existing) == std::cmp::Ordering::Greater)
            .unwrap_or(self.items.len());
        self.items.insert(pos, item);
    }

    #[must_use]
    pub fn into_sorted_vec(self) -> Vec<T> {
        self.items
    }
}

/// Select top `k` elements from an iterator in O(N) average selection + O(k log k) sort without full O(N log N) sort.
#[must_use]
pub fn select_top_k_unstable_by<T>(
    items: impl IntoIterator<Item = T>,
    k: usize,
    mut descending_cmp: impl FnMut(&T, &T) -> std::cmp::Ordering,
) -> Vec<T> {
    if k == 0 {
        return Vec::new();
    }
    let mut vec: Vec<T> = items.into_iter().collect();
    if vec.len() > k {
        vec.select_nth_unstable_by(k - 1, &mut descending_cmp);
        vec.truncate(k);
    }
    vec.sort_unstable_by(descending_cmp);
    vec
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_and_percent_decode_work() {
        assert_eq!(round_n(12.3456, 2), 12.35);
        assert_eq!(round_n(f64::NAN, 2), 0.0);
        assert_eq!(percent_decode("c%3A/dev%20repo"), "c:/dev repo");
        assert!(now_iso_utc().ends_with('Z'));
        assert_eq!(quantile(&[10.0, 20.0, 30.0, 40.0], 0.10), Some(13.0));
        assert_eq!(fmt_commas_u64(1_234_567), "1,234,567");
        assert_eq!(fmt_commas_usd(-1234.5), "-1,234.50");
    }

    #[test]
    fn bounded_ring_topk_and_running_stats_behave_deterministically() {
        let mut ring = BoundedRing::<u32, 3>::new();
        for x in 1..=5 {
            ring.push(x);
        }
        let got: Vec<u32> = ring.iter().copied().collect();
        assert_eq!(got, vec![3, 4, 5]);
        let json = serde_json::to_string(&ring).unwrap_or_default();
        assert_eq!(json, "[3,4,5]");
        let parsed: BoundedRing<u32, 3> = serde_json::from_str("[1,2,3,4]").unwrap_or_default();
        assert_eq!(parsed.iter().copied().collect::<Vec<_>>(), vec![2, 3, 4]);

        let mut top3 = BoundedTopK::new(3);
        for v in [10, 95, 3, 42, 108, 77, 15] {
            top3.push_by(v, Ord::cmp);
        }
        assert_eq!(top3.into_sorted_vec(), vec![108, 95, 77]);
        assert_eq!(
            select_top_k_unstable_by([10, 95, 3, 42, 108, 77, 15], 3, |a, b| b.cmp(a)),
            vec![108, 95, 77]
        );

        let mut st = RunningStats::default();
        st.record(f64::NAN);
        st.record(10.0);
        st.record(30.0);
        assert_eq!(st.count, 2);
        assert_eq!(st.min, Some(10.0));
        assert_eq!(st.max, Some(30.0));
        assert_eq!(st.mean(), 20.0);
    }
}
