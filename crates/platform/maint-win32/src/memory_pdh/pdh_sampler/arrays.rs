use super::{DiskRawSample, PdhCounterKey, PerfSnapshot};
use crate::nt_constants::MAX_TELEMETRY_SAMPLE_GAP_100NS;
use maint_core::FastHashMap;
use maint_core::math::round_n;
use windows_sys::Win32::System::Performance::{
    PDH_HCOUNTER, PDH_MORE_DATA, PDH_RAW_COUNTER_ITEM_W, PdhGetRawCounterArrayW,
};

pub(crate) fn fetch_pdh_array_into(
    ch: PDH_HCOUNTER,
    scratch: &mut Vec<u64>,
) -> &[PDH_RAW_COUNTER_ITEM_W] {
    let mut buf_sz = (scratch.len() * std::mem::size_of::<u64>()) as u32;
    let mut item_cnt = 0u32;
    if buf_sz > 0 {
        // SAFETY: `scratch` is 8-byte aligned and sized for `buf_sz` bytes.
        let rc = unsafe {
            PdhGetRawCounterArrayW(
                ch,
                &mut buf_sz,
                &mut item_cnt,
                scratch.as_mut_ptr().cast::<PDH_RAW_COUNTER_ITEM_W>(),
            )
        };
        if rc == 0 {
            if item_cnt == 0 {
                return &[];
            }
            let max_items = (scratch.len() * std::mem::size_of::<u64>())
                / std::mem::size_of::<PDH_RAW_COUNTER_ITEM_W>().max(1);
            let n = (item_cnt as usize).min(max_items);
            // SAFETY: `PdhGetRawCounterArrayW` populated `n` valid items inside `scratch`.
            return unsafe {
                std::slice::from_raw_parts(scratch.as_ptr().cast::<PDH_RAW_COUNTER_ITEM_W>(), n)
            };
        }
        if rc != PDH_MORE_DATA || buf_sz == 0 {
            return &[];
        }
    } else {
        // SAFETY: probe buffer size for wildcard PDH counter array.
        let rc =
            unsafe { PdhGetRawCounterArrayW(ch, &mut buf_sz, &mut item_cnt, std::ptr::null_mut()) };
        if rc != PDH_MORE_DATA || buf_sz == 0 {
            return &[];
        }
    }

    let need_u64 = (buf_sz as usize).div_ceil(8) + 32;
    if scratch.len() < need_u64 {
        scratch.resize(need_u64, 0);
    }
    let mut act_sz = (scratch.len() * std::mem::size_of::<u64>()) as u32;
    item_cnt = 0;
    // SAFETY: `scratch` is 8-byte aligned and resized >= requested `buf_sz`.
    let rc2 = unsafe {
        PdhGetRawCounterArrayW(
            ch,
            &mut act_sz,
            &mut item_cnt,
            scratch.as_mut_ptr().cast::<PDH_RAW_COUNTER_ITEM_W>(),
        )
    };
    if rc2 != 0 || item_cnt == 0 {
        return &[];
    }
    let max_items = (scratch.len() * std::mem::size_of::<u64>())
        / std::mem::size_of::<PDH_RAW_COUNTER_ITEM_W>().max(1);
    let n = (item_cnt as usize).min(max_items);
    // SAFETY: `PdhGetRawCounterArrayW` populated `n` valid items inside `scratch`.
    unsafe { std::slice::from_raw_parts(scratch.as_ptr().cast::<PDH_RAW_COUNTER_ITEM_W>(), n) }
}

pub(super) fn collect_sum_array(ch: PDH_HCOUNTER, scratch: &mut Vec<u64>) -> i64 {
    let mut sum = 0i64;
    for it in fetch_pdh_array_into(ch, scratch) {
        sum = sum.saturating_add(it.RawValue.FirstValue.max(0));
    }
    sum
}

/// Group per-PID WDDM GPU engine instances by physical engine (`luid_..._phys_..._eng_..._engtype_...`).
#[doc(hidden)]
pub fn gpu_engine_bucket(instance_name: &str) -> &str {
    if let Some(after_pid) = instance_name.strip_prefix("pid_")
        && let Some((_, rest)) = after_pid.split_once('_')
    {
        return rest;
    }
    instance_name
}

pub(crate) fn decode_wide_ptr_ascii_or_string(
    ptr: *const u16,
    ascii_buf: &mut [u8; 256],
) -> std::result::Result<&str, String> {
    if ptr.is_null() {
        return Ok("");
    }
    let mut len = 0usize;
    let mut is_ascii = true;
    while len < 1024 {
        // SAFETY: `ptr` points to NUL-terminated UTF-16 string inside PDH scratch buffer.
        let ch = unsafe { *ptr.add(len) };
        if ch == 0 {
            break;
        }
        if ch < 0x80 && len < ascii_buf.len() {
            ascii_buf[len] = ch as u8;
        } else {
            is_ascii = false;
            break;
        }
        len += 1;
    }
    if is_ascii && len < ascii_buf.len() {
        // Guarantee: all bytes copied into `ascii_buf[..len]` are `< 0x80` (valid ASCII/UTF-8).
        if let Ok(s) = std::str::from_utf8(&ascii_buf[..len]) {
            return Ok(s);
        }
    }
    // SAFETY: fallback to full UTF-16 decoding for non-ASCII or `>=256` length names.
    Err(unsafe { crate::os_env::wide_ptr_to_string(ptr, 1024) })
}

pub(super) fn collect_gpu_engine_array(
    ch: PDH_HCOUNTER,
    scratch: &mut Vec<u64>,
    engines: &mut FastHashMap<String, (i64, u64)>,
) {
    let mut ascii_buf = [0u8; 256];
    for it in fetch_pdh_array_into(ch, scratch) {
        if it.szName.is_null() {
            continue;
        }
        let owned_name;
        let raw_name = match decode_wide_ptr_ascii_or_string(it.szName, &mut ascii_buf) {
            Ok(s) => s,
            Err(s) => {
                owned_name = s;
                &owned_name
            }
        };
        if raw_name.is_empty() {
            continue;
        }
        let bucket = gpu_engine_bucket(raw_name);
        let ts = ((it.RawValue.TimeStamp.dwHighDateTime as u64) << 32)
            | (it.RawValue.TimeStamp.dwLowDateTime as u64);
        let v = it.RawValue.FirstValue.max(0);
        if let Some(entry) = engines.get_mut(bucket) {
            entry.0 = entry.0.saturating_add(v);
            if ts > entry.1 {
                entry.1 = ts;
            }
        } else {
            engines.insert(bucket.to_owned(), (v, ts));
        }
    }
}

/// Parse the 64-bit WDDM adapter LUID (`(high << 32) | low`) from a GPU/NPU engine instance or bucket name.
#[must_use]
pub fn parse_engine_bucket_luid(instance_or_bucket: &str) -> Option<u64> {
    let bucket = gpu_engine_bucket(instance_or_bucket);
    let rest = bucket
        .strip_prefix("luid_")
        .or_else(|| bucket.strip_prefix("LUID_"))?;
    let mut parts = rest.split('_');
    let high_raw = parts.next()?;
    let low_raw = parts.next()?;
    let high_hex = high_raw
        .strip_prefix("0x")
        .or_else(|| high_raw.strip_prefix("0X"))?;
    let low_hex = low_raw
        .strip_prefix("0x")
        .or_else(|| low_raw.strip_prefix("0X"))?;
    let high = u32::from_str_radix(high_hex, 16).ok()?;
    let low = u32::from_str_radix(low_hex, 16).ok()?;
    Some((u64::from(high) << 32) | u64::from(low))
}

/// Compute max utilization (%) across matching WDDM engine buckets between `t0` and `t1`.
///
/// Discards deltas whose elapsed timestamp exceeds `max_gap_100ns` (sleep/suspend gap marker) so
/// callers distinguish missing telemetry (`None`) from genuine idle (`Some(0.0)`).
#[must_use]
pub fn compute_engine_max_pct_with(
    t0: &PerfSnapshot,
    t1: &PerfSnapshot,
    max_gap_100ns: u64,
    include_bucket: impl Fn(&str) -> bool,
) -> Option<f64> {
    if t0.gpu_engine_ticks.is_empty() || t1.gpu_engine_ticks.is_empty() {
        return None;
    }
    let mut max_pct: Option<f64> = None;
    for (eng, &(v1, ts1)) in &t1.gpu_engine_ticks {
        if !include_bucket(eng) {
            continue;
        }
        let Some(&(v0, ts0)) = t0.gpu_engine_ticks.get(eng) else {
            continue;
        };
        if ts1 <= ts0 || v1 < v0 {
            continue;
        }
        let dt = ts1 - ts0;
        if dt > max_gap_100ns {
            continue;
        }
        let pct = ((v1 - v0) as f64 / dt as f64) * 100.0;
        let clamped = round_n(pct.clamp(0.0, 100.0), 1);
        max_pct = Some(max_pct.map_or(clamped, |prev| prev.max(clamped)));
    }
    max_pct
}

/// Compute max utilization (%) across WDDM GPU engine buckets (gap-safe at 65 s).
#[must_use]
pub fn compute_gpu_engine_max_pct(t0: &PerfSnapshot, t1: &PerfSnapshot) -> Option<f64> {
    compute_engine_max_pct_with(t0, t1, MAX_TELEMETRY_SAMPLE_GAP_100NS, |_| true)
}

/// Compute max utilization (%) across WDDM GPU engine buckets, excluding known hardware NPU LUIDs.
#[must_use]
pub fn compute_gpu_engine_max_pct_excluding_luids(
    t0: &PerfSnapshot,
    t1: &PerfSnapshot,
    excluded_luids: &[u64],
) -> Option<f64> {
    compute_engine_max_pct_with(t0, t1, MAX_TELEMETRY_SAMPLE_GAP_100NS, |bucket| {
        if excluded_luids.is_empty() {
            return true;
        }
        parse_engine_bucket_luid(bucket).is_none_or(|luid| !excluded_luids.contains(&luid))
    })
}

/// Compute max utilization (%) across WDDM NPU engine buckets matched strictly by DXCore LUID.
#[must_use]
pub fn compute_npu_engine_max_pct_for_luids(
    t0: &PerfSnapshot,
    t1: &PerfSnapshot,
    npu_luids: &[u64],
) -> Option<f64> {
    if npu_luids.is_empty() {
        return None;
    }
    compute_engine_max_pct_with(t0, t1, MAX_TELEMETRY_SAMPLE_GAP_100NS, |bucket| {
        parse_engine_bucket_luid(bucket).is_some_and(|luid| npu_luids.contains(&luid))
    })
}

pub(super) fn collect_disk_array(
    key: PdhCounterKey,
    ch: PDH_HCOUNTER,
    scratch: &mut Vec<u64>,
    disks: &mut FastHashMap<String, DiskRawSample>,
) {
    let mut ascii_buf = [0u8; 256];
    for it in fetch_pdh_array_into(ch, scratch) {
        if it.szName.is_null() {
            continue;
        }
        let owned_name;
        let name = match decode_wide_ptr_ascii_or_string(it.szName, &mut ascii_buf) {
            Ok(s) => s,
            Err(s) => {
                owned_name = s;
                &owned_name
            }
        };
        if name.is_empty() || name == "_Total" {
            continue;
        }
        let ts = ((it.RawValue.TimeStamp.dwHighDateTime as u64) << 32)
            | (it.RawValue.TimeStamp.dwLowDateTime as u64);
        if !disks.contains_key(name) {
            let owned = name.to_owned();
            disks.insert(
                owned.clone(),
                DiskRawSample {
                    name: owned,
                    ..Default::default()
                },
            );
        }
        let Some(entry) = disks.get_mut(name) else {
            continue;
        };
        entry.ts_100ns = ts;
        match key {
            PdhCounterKey::DiskIdle => entry.idle_100ns = it.RawValue.FirstValue,
            PdhCounterKey::DiskReadBytes => entry.read_bytes = it.RawValue.FirstValue,
            PdhCounterKey::DiskWriteBytes => entry.write_bytes = it.RawValue.FirstValue,
            PdhCounterKey::DiskReadLat => {
                entry.avg_read_ticks = it.RawValue.FirstValue;
                entry.avg_read_base = it.RawValue.SecondValue;
            }
            PdhCounterKey::DiskWriteLat => {
                entry.avg_write_ticks = it.RawValue.FirstValue;
                entry.avg_write_base = it.RawValue.SecondValue;
            }
            PdhCounterKey::DiskQueueLen => entry.queue_len = it.RawValue.FirstValue,
            _ => {}
        }
    }
}
