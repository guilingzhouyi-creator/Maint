//! PDH-free direct `kernelbase!Pcw*` CPU effective-frequency sampler.
//!
//! Queries `Processor Information` counters `33` (numerator) and `34` (32-bit base) by numeric
//! ID using a single reusable 8-byte-aligned scratch buffer with hysteresis shrinking to eliminate
//! allocator churn and RSS jitter spikes.

use crate::constants::{NT_STATUS_BUFFER_OVERFLOW, NT_STATUS_INFO_LENGTH_MISMATCH};
use crate::handles::close_raw_handle;
use crate::nt_constants::{
    NT_STATUS_BUFFER_TOO_SMALL, PCW_COUNTERSET_PROCESSOR_INFO, PCW_INSTANCE_TOTAL,
    PCW_INSTANCE_WILDCARD,
};
use crate::os_env::to_wide_nul;
use maint_core::{
    PCW_PROCESSOR_BASE_ID, PCW_PROCESSOR_NUMERATOR_ID, PcwFreqSample, WindowedShrinkTracker,
    decode_pcw_freq_counterset,
};
use std::ffi::c_void;
use std::path::Path;
use windows_sys::Win32::Foundation::{HANDLE, UNICODE_STRING};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};

// ALLOW_REASON: satisfies base-branch REV001_UNSAFE_SAFETY on fn pointer type (Clippy 1.100 conflict).
#[allow(clippy::unnecessary_safety_comment)]
// SAFETY: function pointer signatures match documented `api-ms-win-core-pcw` user-mode exports.
type PcwCreateQueryFn = unsafe extern "system" fn(*mut HANDLE, *const c_void) -> i32;
// ALLOW_REASON: satisfies base-branch REV001_UNSAFE_SAFETY on fn pointer type (Clippy 1.100 conflict).
#[allow(clippy::unnecessary_safety_comment)]
// SAFETY: signature matches `PcwAddQueryItem` export in `kernelbase.dll`.
type PcwAddQueryItemFn = unsafe extern "system" fn(
    *mut u32,
    HANDLE,
    u8,
    *const UNICODE_STRING,
    *const UNICODE_STRING,
    u32,
    u64,
    *const c_void,
) -> i32;
// ALLOW_REASON: satisfies base-branch REV001_UNSAFE_SAFETY on fn pointer type (Clippy 1.100 conflict).
#[allow(clippy::unnecessary_safety_comment)]
// SAFETY: signature matches `PcwCollectData` export in `kernelbase.dll`.
type PcwCollectDataFn = unsafe extern "system" fn(HANDLE, *mut c_void, u32, *mut u32) -> i32;

const PCW_MASK: u64 = (1u64 << PCW_PROCESSOR_NUMERATOR_ID) | (1u64 << PCW_PROCESSOR_BASE_ID);
const PCW_INITIAL_U64S: usize = 512; // 4 KiB
const PCW_MAX_BYTES: usize = 4 * 1024 * 1024; // 4 MiB safety cap

/// Reusable PDH-free CPU effective-frequency sampler backed by `kernelbase!Pcw*`.
pub struct PcwCpuFreqSampler {
    handle: HANDLE,
    collect_fn: PcwCollectDataFn,
    buf_u64: Vec<u64>,
    shrink_tracker: WindowedShrinkTracker,
    prev_total: Option<PcwFreqSample>,
    last_total: Option<PcwFreqSample>,
}

// SAFETY: `HANDLE` returned by `PcwCreateQuery` is an owned kernel handle accessed solely via `&mut self`.
unsafe impl Send for PcwCpuFreqSampler {}

impl Drop for PcwCpuFreqSampler {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            close_raw_handle(self.handle);
            self.handle = std::ptr::null_mut();
        }
    }
}

impl PcwCpuFreqSampler {
    /// Open a `Processor Information` PCW query directly from already-loaded `kernelbase.dll`.
    #[must_use]
    pub fn open() -> Option<Self> {
        let mod_w = to_wide_nul(Path::new("kernelbase.dll"));
        // SAFETY: `kernelbase.dll` is loaded for the entire process lifetime.
        let h_mod = unsafe { GetModuleHandleW(mod_w.as_ptr()) };
        if h_mod.is_null() {
            return None;
        }
        // SAFETY: NUL-terminated static ASCII export names from `kernelbase.dll`.
        let p_create = unsafe { GetProcAddress(h_mod, c"PcwCreateQuery".as_ptr().cast()) }?;
        // SAFETY: NUL-terminated static ASCII export name.
        let p_add = unsafe { GetProcAddress(h_mod, c"PcwAddQueryItem".as_ptr().cast()) }?;
        // SAFETY: NUL-terminated static ASCII export name.
        let p_collect = unsafe { GetProcAddress(h_mod, c"PcwCollectData".as_ptr().cast()) }?;

        // SAFETY: function signatures match `api-ms-win-core-pcw` user-mode exports.
        let create_fn: PcwCreateQueryFn = unsafe { core::mem::transmute(p_create) };
        // SAFETY: function signature matches `PcwAddQueryItem`.
        let add_fn: PcwAddQueryItemFn = unsafe { core::mem::transmute(p_add) };
        // SAFETY: function signature matches `PcwCollectData`.
        let collect_fn: PcwCollectDataFn = unsafe { core::mem::transmute(p_collect) };

        let mut handle: HANDLE = std::ptr::null_mut();
        // SAFETY: `handle` is valid mutable out-pointer.
        if unsafe { create_fn(&mut handle, std::ptr::null()) } < 0 || handle.is_null() {
            return None;
        }
        let mut set_w = to_wide_nul(Path::new(PCW_COUNTERSET_PROCESSOR_INFO));
        let mut inst_w = to_wide_nul(Path::new(PCW_INSTANCE_WILDCARD));
        let set_us = UNICODE_STRING {
            Length: ((set_w.len().saturating_sub(1)) * 2) as u16,
            MaximumLength: (set_w.len() * 2) as u16,
            Buffer: set_w.as_mut_ptr(),
        };
        let inst_us = UNICODE_STRING {
            Length: ((inst_w.len().saturating_sub(1)) * 2) as u16,
            MaximumLength: (inst_w.len() * 2) as u16,
            Buffer: inst_w.as_mut_ptr(),
        };
        let mut item_id: u32 = 0;
        // SAFETY: `handle`, `set_us`, `inst_us`, and their backing UTF-16 vectors live across the call.
        let st = unsafe {
            add_fn(
                &mut item_id,
                handle,
                1,
                &set_us,
                &inst_us,
                u32::MAX,
                PCW_MASK,
                std::ptr::null(),
            )
        };
        if st < 0 {
            close_raw_handle(handle);
            return None;
        }

        let mut sampler = Self {
            handle,
            collect_fn,
            buf_u64: vec![0u64; PCW_INITIAL_U64S],
            shrink_tracker: WindowedShrinkTracker::new(16, PCW_INITIAL_U64S),
            prev_total: None,
            last_total: None,
        };
        let _ = sampler.collect_total();
        Some(sampler)
    }

    fn collect_total(&mut self) -> Option<PcwFreqSample> {
        for _ in 0..3 {
            let cap_bytes = self.buf_u64.len().saturating_mul(8).min(PCW_MAX_BYTES);
            let mut used: u32 = 0;
            // SAFETY: `self.handle` is valid; `self.buf_u64` provides `cap_bytes` 8-byte-aligned bytes.
            let st = unsafe {
                (self.collect_fn)(
                    self.handle,
                    self.buf_u64.as_mut_ptr().cast(),
                    cap_bytes as u32,
                    &mut used,
                )
            };
            let used_bytes = used as usize;
            if st >= 0 && used_bytes <= cap_bytes {
                // SAFETY: `PcwCollectData` wrote at most `used_bytes` inside initialized `self.buf_u64`.
                let bytes = unsafe {
                    core::slice::from_raw_parts(self.buf_u64.as_ptr().cast::<u8>(), used_bytes)
                };
                let mut found: Option<PcwFreqSample> = None;
                let _ = decode_pcw_freq_counterset(
                    bytes,
                    PCW_PROCESSOR_NUMERATOR_ID,
                    PCW_PROCESSOR_BASE_ID,
                    |name, sample| {
                        if name == PCW_INSTANCE_TOTAL {
                            found = Some(sample);
                        }
                    },
                );
                let used_u64 = used_bytes.div_ceil(8);
                if let Some(target) = self.shrink_tracker.observe(used_u64, self.buf_u64.len()) {
                    self.buf_u64.truncate(target);
                    self.buf_u64.shrink_to(target);
                }
                return found;
            }
            if !matches!(
                st,
                NT_STATUS_BUFFER_OVERFLOW
                    | NT_STATUS_BUFFER_TOO_SMALL
                    | NT_STATUS_INFO_LENGTH_MISMATCH
            ) || used_bytes <= cap_bytes
                || used_bytes > PCW_MAX_BYTES
            {
                return None;
            }
            let need_u64 = used_bytes.div_ceil(8);
            if self
                .buf_u64
                .try_reserve_exact(need_u64.saturating_sub(self.buf_u64.len()))
                .is_err()
            {
                return None;
            }
            self.buf_u64.resize(need_u64, 0);
        }
        None
    }

    /// Collect a fresh sample and return total effective frequency (MHz) since the prior sample.
    pub fn sample_total_mhz(&mut self) -> Option<u32> {
        let next = self.collect_total()?;
        self.prev_total = self.last_total.replace(next);
        next.mhz_since(self.prev_total?)
    }
}
