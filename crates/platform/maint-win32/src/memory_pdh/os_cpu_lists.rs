use super::os_cpu::enable_profile_single_process_privilege;
use maint_core::math::round_n;
use windows_sys::Wdk::System::SystemInformation::NtQuerySystemInformation;
#[cfg(not(any(target_arch = "x86_64", target_arch = "x86")))]
use windows_sys::Win32::System::SystemInformation::GetTickCount64;
use windows_sys::Win32::System::SystemInformation::{GetSystemInfo, SYSTEM_INFO};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StandbyRescueSkipReason {
    Disabled,
    PostWakeGrace,
    CooldownActive,
    TypeAFreeZeroSpike,
    HighCommitOrStandbyHealthy,
    InsufficientLowPriorityStandby,
    LowPriorityShareTooSmall,
}

#[derive(Debug, Clone, Copy)]
pub struct StandbyRescueDecision {
    pub should_purge: bool,
    pub skip_reason: Option<StandbyRescueSkipReason>,
    pub low_prio_gb: f64,
    pub high_prio_gb: f64,
    pub free_zero_gb: f64,
}

/// Host virtual memory page size queried once via `GetSystemInfo` (fallback 4096 bytes).
#[must_use]
pub fn system_page_size_bytes() -> u64 {
    static PAGE_SIZE: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *PAGE_SIZE.get_or_init(|| {
        // SAFETY: `SYSTEM_INFO` is POD zero-initialized and populated by `GetSystemInfo`.
        let mut info = unsafe { std::mem::zeroed::<SYSTEM_INFO>() };
        // SAFETY: `info` points to writable `SYSTEM_INFO` storage.
        unsafe { GetSystemInfo(&mut info) };
        if info.dwPageSize > 0 {
            u64::from(info.dwPageSize)
        } else {
            4096
        }
    })
}

/// Evaluate whether `NtSetSystemInformation(MemoryPurgeLowPriorityStandbyList)` should run
/// (distinguishing Type-B cold Standby bloat from Type-A working-set spikes).
#[must_use]
pub fn evaluate_low_priority_standby_rescue(
    lists: &SystemMemoryListStats,
    commit_pct: f64,
    cfg: &maint_core::RuntimeMonCfg,
    last_rescue_age_min: Option<f64>,
    since_wake_sec: Option<f64>,
) -> StandbyRescueDecision {
    let page_to_gb = system_page_size_bytes() as f64 / maint_core::math::BYTES_PER_GIB;
    let free_zero_gb = round_n(
        (lists.zero_page_count.saturating_add(lists.free_page_count)) as f64 * page_to_gb,
        2,
    );
    let low_prio_gb = lists.low_priority_standby_gb;
    let high_prio_gb = lists.high_priority_standby_gb;
    let mk = |should_purge, skip_reason| StandbyRescueDecision {
        should_purge,
        skip_reason,
        low_prio_gb,
        high_prio_gb,
        free_zero_gb,
    };
    if !cfg.enable_low_priority_standby_rescue {
        return mk(false, Some(StandbyRescueSkipReason::Disabled));
    }
    if since_wake_sec.is_some_and(|s| s < 90.0) {
        return mk(false, Some(StandbyRescueSkipReason::PostWakeGrace));
    }
    let cooldown_m = cfg.resolved_standby_rescue_cooldown_minutes();
    if last_rescue_age_min.is_some_and(|m| m < cooldown_m) {
        return mk(false, Some(StandbyRescueSkipReason::CooldownActive));
    }
    let max_fz = if cfg.standby_squeeze_max_free_zero_gb > 0.0 {
        cfg.standby_squeeze_max_free_zero_gb
    } else {
        2.0
    };
    if free_zero_gb >= max_fz {
        return mk(false, Some(StandbyRescueSkipReason::TypeAFreeZeroSpike));
    }
    let sb_warn = if cfg.standby_warn_gb > 0.0 {
        cfg.standby_warn_gb
    } else {
        4.0
    };
    let commit_trigger = commit_pct >= cfg.resolved_standby_rescue_commit_pct();
    let total_sb = (low_prio_gb + high_prio_gb).max(0.01);
    let share = low_prio_gb / total_sb;
    let effective_low_gb = if lists.standby_priority_pages.iter().any(|&p| p > 0) {
        let p0_gb = round_n(lists.standby_priority_pages[0] as f64 * page_to_gb, 3);
        if p0_gb > 0.0 {
            p0_gb.max(low_prio_gb * 0.5)
        } else {
            low_prio_gb
        }
    } else {
        low_prio_gb
    };
    // Guard narrow 2..4GB dead-zone by allowing cold Priority-0-dominated Type-B bloat when commit >= 72%.
    let cold_type_b_bloat = low_prio_gb >= sb_warn * 1.5
        && free_zero_gb < max_fz * 0.5
        && share >= 0.70
        && commit_pct >= 72.0;
    let standby_tight = lists.standby_total_gb < sb_warn || commit_trigger || cold_type_b_bloat;
    if !standby_tight {
        return mk(
            false,
            Some(StandbyRescueSkipReason::HighCommitOrStandbyHealthy),
        );
    }
    if effective_low_gb < cfg.resolved_standby_rescue_min_low_prio_gb() {
        return mk(
            false,
            Some(StandbyRescueSkipReason::InsufficientLowPriorityStandby),
        );
    }
    if share < 0.60 {
        return mk(
            false,
            Some(StandbyRescueSkipReason::LowPriorityShareTooSmall),
        );
    }
    mk(true, None)
}

/// Kernel physical memory page-list breakdown across Standby Priorities `0..=7` (`NtQuerySystemInformation(80)`).
#[derive(Debug, Clone, Default)]
pub struct SystemMemoryListStats {
    pub zero_page_count: u64,
    pub free_page_count: u64,
    pub modified_page_count: u64,
    pub modified_no_write_page_count: u64,
    pub bad_page_count: u64,
    pub standby_priority_pages: [u64; 8],
    pub repurposed_priority_pages: [u64; 8],
    pub standby_priority_mb: [f64; 8],
    pub low_priority_standby_gb: f64,
    pub high_priority_standby_gb: f64,
    pub standby_total_gb: f64,
    pub modified_gb: f64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct RawSystemMemoryListInfoV1 {
    zero_page_count: usize,
    free_page_count: usize,
    modified_page_count: usize,
    modified_no_write_page_count: usize,
    bad_page_count: usize,
    page_count_by_priority: [usize; 8],
    repurposed_pages_by_priority: [usize; 8],
}

/// Query live Standby Priority 0..7, Modified, Zero, and Free page counts via `NtQuerySystemInformation(SystemMemoryListInformation = 80)`.
/// Returns `None` gracefully when `SeProfileSingleProcessPrivilege` is unavailable (non-elevated token).
#[must_use]
pub fn query_system_memory_lists() -> Option<SystemMemoryListStats> {
    use crate::constants::{
        NT_STATUS_INFO_LENGTH_MISMATCH, NT_STATUS_SUCCESS, SYSTEM_MEMORY_LIST_INFORMATION_CLASS,
    };
    let _ = enable_profile_single_process_privilege();
    let mut raw_u64 = [0u64; 24]; // 192 bytes >= both 168B (Win10) and 176B (Win11) structs
    let mut ret_len = 0u32;
    let try_sizes = [
        std::mem::size_of::<RawSystemMemoryListInfoV1>() + std::mem::size_of::<usize>(),
        std::mem::size_of::<RawSystemMemoryListInfoV1>(),
    ];
    let mut succeeded = false;
    for sz in try_sizes {
        let mut try_len = sz as u32;
        // SAFETY: `raw_u64` holds >= `try_len` writable bytes for `SYSTEM_MEMORY_LIST_INFORMATION`.
        let status = unsafe {
            NtQuerySystemInformation(
                SYSTEM_MEMORY_LIST_INFORMATION_CLASS,
                raw_u64.as_mut_ptr().cast(),
                try_len,
                &mut ret_len,
            )
        };
        if status == NT_STATUS_SUCCESS {
            succeeded = true;
            break;
        }
        if status == NT_STATUS_INFO_LENGTH_MISMATCH
            && (ret_len as usize) >= std::mem::size_of::<RawSystemMemoryListInfoV1>()
            && (ret_len as usize) <= raw_u64.len() * std::mem::size_of::<u64>()
        {
            try_len = ret_len;
            // SAFETY: `ret_len` fits inside `raw_u64` bounds validated above.
            let retry_status = unsafe {
                NtQuerySystemInformation(
                    SYSTEM_MEMORY_LIST_INFORMATION_CLASS,
                    raw_u64.as_mut_ptr().cast(),
                    try_len,
                    &mut ret_len,
                )
            };
            if retry_status == NT_STATUS_SUCCESS {
                succeeded = true;
                break;
            }
        }
    }
    if !succeeded {
        return None;
    }
    // SAFETY: first `size_of::<RawSystemMemoryListInfoV1>()` bytes populated by `NtQuerySystemInformation`.
    let raw =
        unsafe { std::ptr::read_unaligned(raw_u64.as_ptr().cast::<RawSystemMemoryListInfoV1>()) };
    let page_bytes = system_page_size_bytes() as f64;
    let to_mb = page_bytes / maint_core::math::BYTES_PER_MIB;
    let to_gb = page_bytes / maint_core::math::BYTES_PER_GIB;
    let mut standby_pages = [0u64; 8];
    let mut repurposed_pages = [0u64; 8];
    let mut standby_mb = [0.0f64; 8];
    let mut low_pages = 0u64;
    let mut high_pages = 0u64;
    for i in 0..8 {
        let sp = raw.page_count_by_priority[i] as u64;
        standby_pages[i] = sp;
        repurposed_pages[i] = raw.repurposed_pages_by_priority[i] as u64;
        standby_mb[i] = round_n(sp as f64 * to_mb, 1);
        if i <= 4 {
            low_pages = low_pages.saturating_add(sp);
        } else {
            high_pages = high_pages.saturating_add(sp);
        }
    }
    let total_standby_pages = low_pages.saturating_add(high_pages);
    Some(SystemMemoryListStats {
        zero_page_count: raw.zero_page_count as u64,
        free_page_count: raw.free_page_count as u64,
        modified_page_count: raw.modified_page_count as u64,
        modified_no_write_page_count: raw.modified_no_write_page_count as u64,
        bad_page_count: raw.bad_page_count as u64,
        standby_priority_pages: standby_pages,
        repurposed_priority_pages: repurposed_pages,
        standby_priority_mb: standby_mb,
        low_priority_standby_gb: round_n(low_pages as f64 * to_gb, 3),
        high_priority_standby_gb: round_n(high_pages as f64 * to_gb, 3),
        standby_total_gb: round_n(total_standby_pages as f64 * to_gb, 3),
        modified_gb: round_n(raw.modified_page_count as f64 * to_gb, 3),
    })
}

/// Zero-syscall kernel interrupt time in milliseconds read atomically via `KUSER_SHARED_DATA` (`0x7FFE0000 + 0x08`).
#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
#[must_use]
#[inline]
pub fn read_kuser_interrupt_time_ms() -> u64 {
    let base = crate::constants::KUSER_SHARED_DATA_VA as *const u8;
    loop {
        // SAFETY: `KUSER_SHARED_DATA` is mapped read-only at `0x7FFE_0000` in every x86/x64 Windows process.
        // Retrying when `High1Time != High2Time` guarantees a torn-read-free 64-bit `KSYSTEM_TIME`.
        let (hi1, lo, hi2) = unsafe {
            let h1 = std::ptr::read_volatile(base.add(0x0C).cast::<i32>());
            let l = std::ptr::read_volatile(base.add(0x08).cast::<u32>());
            let h2 = std::ptr::read_volatile(base.add(0x10).cast::<i32>());
            (h1, l, h2)
        };
        if hi1 == hi2 {
            let ticks_100ns = ((hi1 as u32 as u64) << 32) | u64::from(lo);
            return ticks_100ns / 10_000;
        }
        std::hint::spin_loop();
    }
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "x86")))]
#[must_use]
#[inline]
pub fn read_kuser_interrupt_time_ms() -> u64 {
    // SAFETY: Win32 monotonic millisecond tick count fallback on non-x86 architectures.
    unsafe { GetTickCount64() }
}
