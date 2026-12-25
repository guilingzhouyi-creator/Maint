//! Thin Ring 0 hardware glue around `os_tcb::mm::PagePoolController` (`#![cfg(target_os = "none")]`).
//!
//! All 2-level bitmap allocation, per-domain quotas, rescue reserve enforcement, and double-free
//! auditing live in zero-unsafe `os-tcb::mm::PagePoolController`; this file holds only the
//! spinlock, boot-immutable HHDM base, and `os_arch_x86_64::paging::zero_frame` hardware scrub.

#![cfg(target_os = "none")]

use core::sync::atomic::{AtomicBool, Ordering};

use os_abi::arch_port::FrameId;
use os_abi::error::KernelErrorCode;
use os_arch_x86_64::paging::zero_frame;
use os_tcb::mm::PagePoolController;

struct KernelMemoryDomainGlue {
    hhdm_offset: u64,
    peak_pages: u32,
    scrubbed_pages: u32,
    pool: PagePoolController<16, 16>,
}

static MEM_DOMAIN_LOCK: AtomicBool = AtomicBool::new(false);
static mut MEM_DOMAIN: KernelMemoryDomainGlue = KernelMemoryDomainGlue {
    hhdm_offset: 0,
    peak_pages: 0,
    scrubbed_pages: 0,
    pool: PagePoolController::new_zero(),
};

#[inline(never)]
fn acquire_mem_domain() -> &'static mut KernelMemoryDomainGlue {
    while MEM_DOMAIN_LOCK
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
    let ptr = &raw mut MEM_DOMAIN;
    // SAFETY: Caller holds `MEM_DOMAIN_LOCK` (`Acquire`) until storing `false` (`Release`).
    unsafe { &mut *ptr }
}

/// Seed the reusable Ring 0 physical frame domain once on BSP boot.
#[cold]
pub fn init_kernel_memory_domains(hhdm: u64, base: u64, end: u64, _total_usable_pages: u64) {
    if hhdm == 0 || base == 0 || end <= base {
        return;
    }
    let ptr = &raw mut MEM_DOMAIN;
    // SAFETY: Single-BSP Ring 0 boot initialization; all static tables live in `.bss`.
    unsafe {
        let state = &mut *ptr;
        if state.pool.total_pages() == 0 {
            state.hhdm_offset = hhdm;
            let _ = state.pool.init_range(base, end);
            let _ = state
                .pool
                .set_domain_quota(os_abi::constants::DOMAIN_CONSOLE, 768);
            let _ = state
                .pool
                .set_domain_quota(os_abi::constants::DOMAIN_GOV, 768);
        }
    }
}

/// Allocate `count` physically contiguous zeroed 4 KiB frames charged against `domain_id`.
#[inline(never)]
pub fn alloc_contiguous_zeroed_frames_for(
    domain_id: u16,
    count: usize,
) -> Result<FrameId, KernelErrorCode> {
    let state = acquire_mem_domain();
    let hhdm = state.hhdm_offset;
    let res = state.pool.alloc_contiguous_for(domain_id, count);
    if let Ok(base) = res {
        let used = u32::from(state.pool.used_pages());
        if used > state.peak_pages {
            state.peak_pages = used;
        }
        for i in 0..count {
            let _ = zero_frame(
                hhdm,
                FrameId(base.0 + (i as u64) * os_abi::constants::ABI_PAGE_BYTES_U64),
            );
        }
    }
    MEM_DOMAIN_LOCK.store(false, Ordering::Release);
    res
}

/// Allocate one zeroed 4 KiB physical frame charged against `domain_id`'s Ring 0 quota in O(1).
#[inline]
pub fn alloc_zeroed_frame_for(domain_id: u16) -> Result<FrameId, KernelErrorCode> {
    alloc_contiguous_zeroed_frames_for(domain_id, 1)
}

/// Zero-scrub a 4 KiB physical frame through HHDM, credit `domain_id`, and return it for reuse.
#[cold]
#[inline(never)]
pub fn free_and_scrub_frame_for(domain_id: u16, frame: FrameId) -> bool {
    let state = acquire_mem_domain();
    let hhdm = state.hhdm_offset;
    let released = state.pool.free_frame_for(domain_id, frame, true);
    if released {
        state.scrubbed_pages = state.scrubbed_pages.saturating_add(1);
        let _ = zero_frame(hhdm, frame);
    }
    MEM_DOMAIN_LOCK.store(false, Ordering::Release);
    released
}

/// Live physical frame usage (`in_use_dynamic_pages`) for Domain A fast status.
#[inline]
pub fn live_used_pages() -> u64 {
    let ptr = &raw const MEM_DOMAIN;
    // SAFETY: Single-core BSP read of `.bss` counter updated under `MEM_DOMAIN_LOCK`.
    unsafe { u64::from((*ptr).pool.used_pages()) }
}

/// Store live page-pool telemetry into `KernelRuntimeTelemetry` words `11..15`, and when
/// `mem_event_kind != u8::MAX` publish one lock-free sample into Domain B `KernelMemMonitorRing`.
#[inline(never)]
pub fn store_pool_telemetry(
    rt: &os_abi::runtime_telemetry::KernelRuntimeTelemetry,
    iommu_units: u8,
    portal_hhdm_va: u64,
    base_committed: u64,
    total_pages: u64,
    surf_pages: u16,
    demand_mapped: u16,
    tick: u64,
    mem_event_kind: u8,
) {
    let ptr = &raw const MEM_DOMAIN;
    // SAFETY: Single-core BSP read of `.bss` pool accounting updated under `MEM_DOMAIN_LOCK`.
    unsafe {
        let st = &*ptr;
        let ps = st.pool.stats();
        let peak = st.peak_pages.max(u32::from(ps.used_pages));
        rt.store_word(
            11,
            u64::from(ps.total_pages) | (u64::from(ps.used_pages) << 32),
        );
        rt.store_word(12, u64::from(ps.free_pages) | (u64::from(peak) << 32));
        rt.store_word(
            13,
            u64::from(ps.double_free_rejects) | (u64::from(ps.quota_rejects) << 32),
        );
        rt.store_word(
            14,
            u64::from(st.scrubbed_pages)
                | (u64::from(st.pool.rescue_reserve_pages()) << 32)
                | (u64::from(ps.pressure as u8) << 48)
                | (u64::from(iommu_units) << 56),
        );
        if mem_event_kind != u8::MAX && portal_hhdm_va != 0 {
            let ring = &*(portal_hhdm_va
                .wrapping_add(os_abi::constants::KERN_CONSOLE_SHM_MEM_MONITOR_OFF as u64)
                as *const os_abi::mem_monitor::KernelMemMonitorRing);
            let committed = (base_committed as u32).wrapping_add(u32::from(ps.used_pages));
            let peak_total = (base_committed as u32).wrapping_add(peak);
            ring.record_raw_sample(
                tick,
                u64::from(committed)
                    | (u64::from(ps.used_pages) << 32)
                    | (u64::from(surf_pages) << 48),
                u64::from(demand_mapped)
                    | (u64::from(st.scrubbed_pages as u16) << 16)
                    | (u64::from(peak_total) << 32),
                (total_pages & 0xFFFF_FFFF) | (u64::from(mem_event_kind) << 32),
            );
        }
    }
}

/// Active HHDM offset initialized during BSP boot (used by Ring 0 demand paging).
#[inline]
pub fn hhdm_offset() -> u64 {
    let ptr = &raw const MEM_DOMAIN;
    // SAFETY: Single-core BSP read of boot-immutable `.bss` HHDM base.
    unsafe { (*ptr).hhdm_offset }
}
