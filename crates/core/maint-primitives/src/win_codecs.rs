//! `#![no_std]` zero-allocation binary codecs for Win11 kernel telemetry and jitter-free buffer sizing.
//!
//! Pure byte-slice decoders keep bounds verification testable across Linux, MSVC, GNU, and
//! `#![no_std]` builds with zero unsafe code:
//! - [`ProcessDiskCounters`] + [`decode_process_disk_counters_trailer`]: Win11 24H2+ inline 40 B trailer.
//! - [`PcwFreqSample`] + [`decode_pcw_freq_counterset`]: stack-only `kernelbase!Pcw*` counterset decoder.
//! - [`WindowedShrinkTracker`]: hysteresis buffer shrinker preventing alloc/free RSS jitter spikes.

/// Win11 24H2+ `PROCESS_DISK_COUNTERS` (40 B) embedded between thread records and `ImageName`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProcessDiskCounters {
    pub read_bytes: u64,
    pub write_bytes: u64,
    pub read_ops: u64,
    pub write_ops: u64,
    pub flush_ops: u64,
}

pub const PROCESS_DISK_COUNTERS_LEN: usize = 5 * 8;

/// Safely decode the inline 40 B `PROCESS_DISK_COUNTERS` trailer from one `SystemProcessInformation` record.
///
/// Requires explicit numeric space strictly before `ImageName.Buffer` (not just spare allocation
/// capacity), rejecting pre-24H2 layouts where that region holds string characters.
#[must_use]
pub fn decode_process_disk_counters_trailer(
    record: &[u8],
    header_bytes: usize,
    thread_count: usize,
    thread_bytes: usize,
    image_name_rel_offset: usize,
    image_name_max_bytes: usize,
) -> Option<ProcessDiskCounters> {
    let trailer_off = header_bytes.checked_add(thread_count.checked_mul(thread_bytes)?)?;
    let trailer_end = trailer_off.checked_add(PROCESS_DISK_COUNTERS_LEN)?;
    if image_name_rel_offset < trailer_end {
        return None;
    }
    if image_name_rel_offset.checked_add(image_name_max_bytes)? > record.len() {
        return None;
    }
    let slice = record.get(trailer_off..trailer_end)?;
    let read_u64 = |idx: usize| -> Option<u64> {
        let off = idx * 8;
        let bytes: [u8; 8] = slice.get(off..off + 8)?.try_into().ok()?;
        Some(u64::from_le_bytes(bytes))
    };
    Some(ProcessDiskCounters {
        read_bytes: read_u64(0)?,
        write_bytes: read_u64(1)?,
        read_ops: read_u64(2)?,
        write_ops: read_u64(3)?,
        flush_ops: read_u64(4)?,
    })
}

/// Raw numerator (id 33) and 32-bit base (id 34) pair from `Processor Information` PCW counterset.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PcwFreqSample {
    pub instance_id: u32,
    pub numerator: u64,
    pub base: u32,
}

impl PcwFreqSample {
    /// Compute effective frequency (MHz) since `prev`, tolerating 32-bit base wraparound.
    #[inline]
    #[must_use]
    pub fn mhz_since(self, prev: Self) -> Option<u32> {
        if self.instance_id != prev.instance_id {
            return None;
        }
        let base_delta = self.base.wrapping_sub(prev.base);
        if base_delta == 0 {
            return None;
        }
        let num_delta = self.numerator.checked_sub(prev.numerator)?;
        let mhz = (num_delta as f64) / f64::from(base_delta);
        if !mhz.is_finite() || !(100.0..=15_000.0).contains(&mhz) {
            return None;
        }
        Some(crate::stats::floor_f64(mhz + 0.5) as u32)
    }
}

pub const PCW_PROCESSOR_NUMERATOR_ID: u16 = 33;
pub const PCW_PROCESSOR_BASE_ID: u16 = 34;

#[inline]
fn read_le_u32(bytes: &[u8], off: usize) -> Option<u32> {
    let arr: [u8; 4] = bytes.get(off..off + 4)?.try_into().ok()?;
    Some(u32::from_le_bytes(arr))
}

#[inline]
fn split_pcw_block(bytes: &[u8], min_size: usize) -> Option<(&[u8], &[u8])> {
    let size = read_le_u32(bytes, 0)? as usize;
    if size < min_size {
        return None;
    }
    bytes.split_at_checked(size)
}

/// Zero-allocation decoder for a `kernelbase!PcwCollectData` binary buffer.
///
/// Calls `on_row(instance_name_ascii, sample)` using a fixed 32-byte stack buffer for each
/// instance name (e.g. `"0,0"`, `"_Total"`), returning `None` on any truncated or malformed block.
pub fn decode_pcw_freq_counterset(
    bytes: &[u8],
    numerator_id: u16,
    base_id: u16,
    mut on_row: impl FnMut(&str, PcwFreqSample),
) -> Option<()> {
    let (root, _) = split_pcw_block(bytes, 12)?;
    if read_le_u32(root, 8)? != 1 {
        return None;
    }
    let set_off = read_le_u32(root, 4)? as usize;
    if set_off < 12 {
        return None;
    }
    let (set, _) = split_pcw_block(root.get(set_off..)?, 12)?;
    let rows_off = read_le_u32(set, 4)? as usize;
    if rows_off < 12 {
        return None;
    }
    let row_count = read_le_u32(set, 8)?;
    let mut rows = set.get(rows_off..)?;
    let mut name_buf = [0u8; 32];

    for _ in 0..row_count {
        let row;
        (row, rows) = split_pcw_block(rows, 16)?;
        let instance_id = read_le_u32(row, 4)?;
        let fields_off = read_le_u32(row, 8)? as usize;
        let field_count = read_le_u32(row, 12)?;
        let wide = row.get(16..fields_off)?;

        let mut name_len = 0usize;
        let mut valid_name = true;
        let mut saw_nul = false;
        for pair in wide.as_chunks::<2>().0 {
            let unit = u16::from_le_bytes(*pair);
            if unit == 0 {
                saw_nul = true;
                break;
            }
            if unit > 127 || name_len >= name_buf.len() {
                valid_name = false;
                break;
            }
            name_buf[name_len] = unit as u8;
            name_len += 1;
        }
        if !saw_nul || !valid_name || name_len == 0 {
            continue;
        }

        let mut fields = row.get(fields_off..)?;
        let mut numerator: Option<u64> = None;
        let mut base: Option<u32> = None;
        for _ in 0..field_count {
            let field;
            (field, fields) = split_pcw_block(fields, 8)?;
            let id = u16::from_le_bytes([field[4], field[5]]);
            let sz = u16::from_le_bytes([field[6], field[7]]) as usize;
            let data = field.get(8..)?.get(..sz)?;
            match (id, sz) {
                (i, 8) if i == numerator_id => {
                    let arr: [u8; 8] = data.try_into().ok()?;
                    numerator = Some(u64::from_le_bytes(arr));
                }
                (i, 4) if i == base_id => {
                    let arr: [u8; 4] = data.try_into().ok()?;
                    base = Some(u32::from_le_bytes(arr));
                }
                _ => {}
            }
        }
        if let (Some(numerator), Some(base)) = (numerator, base)
            && let Ok(name) = core::str::from_utf8(&name_buf[..name_len])
        {
            on_row(
                name,
                PcwFreqSample {
                    instance_id,
                    numerator,
                    base,
                },
            );
        }
    }
    Some(())
}

/// Hysteresis peak-window tracker preventing repeated buffer shrink/grow RSS jitter spikes.
#[derive(Debug, Clone, Copy)]
pub struct WindowedShrinkTracker {
    window_samples: u32,
    samples_seen: u32,
    peak_used: usize,
    min_capacity: usize,
}

impl WindowedShrinkTracker {
    #[must_use]
    pub const fn new(window_samples: u32, min_capacity: usize) -> Self {
        Self {
            window_samples: if window_samples == 0 {
                1
            } else {
                window_samples
            },
            samples_seen: 0,
            peak_used: 0,
            min_capacity,
        }
    }

    /// Observe `used` against `current_cap`; returns `Some(target_cap)` only after a full
    /// window where peak usage remained strictly below `current_cap / 2`.
    pub fn observe(&mut self, used: usize, current_cap: usize) -> Option<usize> {
        if used > self.peak_used {
            self.peak_used = used;
        }
        self.samples_seen = self.samples_seen.saturating_add(1);
        if self.samples_seen < self.window_samples {
            return None;
        }
        let peak = self.peak_used;
        self.samples_seen = 0;
        self.peak_used = 0;
        if current_cap <= self.min_capacity {
            return None;
        }
        let target = peak.saturating_add(peak / 4).max(self.min_capacity);
        (target < current_cap / 2).then_some(target)
    }
}

/// Decoded NTFS `$DATA` attribute non-resident extent (`lcn == 0` denotes a sparse zero run).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MftDataRun {
    pub lcn: u64,
    pub clusters: u64,
}

/// Pure `#![no_std]` NTFS run-list decoder with sign-extended LCN delta arithmetic.
///
/// Stops cleanly on the terminator byte (`0x00`) and returns `None` on malformed/truncated runs
/// or overflow past `i64`/`u64` bounds.
#[must_use]
pub fn decode_mft_run_list(raw: &[u8]) -> Option<alloc::vec::Vec<MftDataRun>> {
    let mut runs = alloc::vec::Vec::new();
    let mut pos = 0usize;
    let mut cur_lcn: i128 = 0;
    while let Some(&header) = raw.get(pos) {
        if header == 0 {
            return Some(runs);
        }
        pos += 1;
        let len_bytes = (header & 0x0F) as usize;
        let off_bytes = (header >> 4) as usize;
        if len_bytes == 0 || len_bytes > 8 || off_bytes > 8 {
            return None;
        }
        let len_slice = raw.get(pos..pos.checked_add(len_bytes)?)?;
        pos += len_bytes;
        let mut clusters = 0u64;
        for (i, &b) in len_slice.iter().enumerate() {
            clusters |= u64::from(b) << (i * 8);
        }
        if off_bytes == 0 {
            runs.push(MftDataRun { lcn: 0, clusters });
            continue;
        }
        let off_slice = raw.get(pos..pos.checked_add(off_bytes)?)?;
        pos += off_bytes;
        let mut delta = 0i128;
        for (i, &b) in off_slice.iter().enumerate() {
            delta |= i128::from(b) << (i * 8);
        }
        let sign_bit = 1i128 << (off_bytes * 8 - 1);
        if (delta & sign_bit) != 0 {
            delta -= sign_bit << 1;
        }
        cur_lcn = cur_lcn.checked_add(delta)?;
        if cur_lcn < 0 || cur_lcn > i128::from(u64::MAX) {
            return None;
        }
        runs.push(MftDataRun {
            lcn: cur_lcn as u64,
            clusters,
        });
    }
    Some(runs)
}

/// Fast non-cryptographic Fx-style 64-bit hasher for in-memory PID/path/event tables.
#[derive(Debug, Clone, Copy, Default)]
pub struct FastFxHasher64 {
    state: u64,
}

const FX_SEED: u64 = 0x517c_c1b7_2722_0a95;

impl FastFxHasher64 {
    #[inline]
    #[must_use]
    pub const fn new() -> Self {
        Self { state: 0 }
    }

    #[inline]
    pub fn write_u64(&mut self, value: u64) {
        self.state = (self.state.rotate_left(5) ^ value).wrapping_mul(FX_SEED);
    }

    #[inline]
    pub fn write_bytes(&mut self, mut bytes: &[u8]) {
        while let Some((chunk, rest)) = bytes.split_first_chunk::<8>() {
            self.write_u64(u64::from_ne_bytes(*chunk));
            bytes = rest;
        }
        if let Some((chunk, rest)) = bytes.split_first_chunk::<4>() {
            self.write_u64(u64::from(u32::from_ne_bytes(*chunk)));
            bytes = rest;
        }
        if let Some((chunk, rest)) = bytes.split_first_chunk::<2>() {
            self.write_u64(u64::from(u16::from_ne_bytes(*chunk)));
            bytes = rest;
        }
        if let Some((&last, _)) = bytes.split_first() {
            self.write_u64(u64::from(last));
        }
    }

    #[inline]
    #[must_use]
    pub const fn finish(self) -> u64 {
        self.state
    }
}
