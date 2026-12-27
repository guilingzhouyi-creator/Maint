//! Thin Ring 0 hardware glue around `os_tcb::mm::DynamicZonePool` and `MemoryCompactionEngine`
//! (`#![cfg(target_os = "none")]`).
//!
//! Removes the fixed 1024-page (4 MiB) pool cap by self-hosting zone bitmaps in HHDM physical RAM,
//! scaling domain quotas proportionally from hardware-probed RAM, enforcing Zero-on-Free +
//! quarantine, emitting `MemoryPressure` upcalls, and folding all-zero user demand pages.

#![cfg(target_os = "none")]

use core::sync::atomic::{AtomicBool, Ordering};

use os_abi::arch_port::FrameId;
use os_abi::constants::{DOMAIN_CONSOLE, DOMAIN_GOV, MEM_POOL_MIN_DOMAIN_QUOTA_PAGES};
use os_abi::error::KernelErrorCode;
use os_arch_x86_64::paging::zero_frame;
use os_tcb::mm::{
    KernelMemoryController, MAX_PHYS_ZONES, MemoryCompactionEngine, ZoneBitmapAccess,
    required_bitmap_pages,
};

use crate::boot::boot_discovery::UsableZoneTable;

struct HhdmZoneBitmap<'a> {
    bitmap_va: &'a [u64; MAX_PHYS_ZONES],
}

impl ZoneBitmapAccess for HhdmZoneBitmap<'_> {
    #[inline(always)]
    fn word_load(&self, zone_idx: usize, word_idx: usize) -> u64 {
        let va =
            self.bitmap_va[zone_idx & (MAX_PHYS_ZONES - 1)].wrapping_add((word_idx as u64) << 3);
        // SAFETY: `bitmap_va[zone_idx]` points to dedicated zeroed HHDM bitmap pages for `zone_idx`.
        unsafe { core::ptr::read(va as *const u64) }
    }

    #[inline(always)]
    fn word_store(&mut self, zone_idx: usize, word_idx: usize, val: u64) {
        let va =
            self.bitmap_va[zone_idx & (MAX_PHYS_ZONES - 1)].wrapping_add((word_idx as u64) << 3);
        // SAFETY: `bitmap_va[zone_idx]` points to dedicated HHDM WB-RAM bitmap pages held under `MEM_DOMAIN_LOCK`.
        unsafe { core::ptr::write(va as *mut u64, val) }
    }
}

struct KernelMemoryDomainGlue {
    controller: KernelMemoryController<MAX_PHYS_ZONES, 16>,
    hhdm_offset: u64,
    peak_pages: u32,
    scrubbed_pages: u32,
    bitmap_va: [u64; MAX_PHYS_ZONES],
    compaction: MemoryCompactionEngine,
}

static MEM_DOMAIN_LOCK: AtomicBool = AtomicBool::new(false);
static mut MEM_DOMAIN: KernelMemoryDomainGlue = KernelMemoryDomainGlue {
    controller: KernelMemoryController::new_zero(),
    hhdm_offset: 0,
    peak_pages: 0,
    scrubbed_pages: 0,
    bitmap_va: [0; MAX_PHYS_ZONES],
    compaction: MemoryCompactionEngine::new_zero(),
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

#[cold]
#[inline(never)]
fn zero_frames_run(hhdm: u64, base: u64, count: usize) {
    let mut i = 0usize;
    while i < count {
        let _ = zero_frame(hhdm, FrameId(base + ((i as u64) << 12)));
        i += 1;
    }
}

/// Seed the dynamic multi-zone Ring 0 physical frame pool from all UEFI-probed usable zones.
#[cold]
#[inline(never)]
pub fn init_kernel_memory_domains(hhdm: u64, zones: &UsableZoneTable, _total_usable_pages: u64) {
    if hhdm == 0 || zones.count == 0 {
        return;
    }
    let ptr = &raw mut MEM_DOMAIN;
    // SAFETY: Single-BSP Ring 0 boot initialization; all static tables live in `.bss`.
    unsafe {
        let state = &mut *ptr;
        if state.controller.pool().total_pages() != 0 {
            return;
        }
        state.hhdm_offset = hhdm;
        let mut zi = 0usize;
        while zi < zones.count && zi < MAX_PHYS_ZONES {
            let (base, end) = zones.zones[zi];
            zi += 1;
            if base == 0 || end <= base {
                continue;
            }
            let raw_pages = ((end - base) >> 12).min(u64::from(u32::MAX)) as u32;
            let bm_pages = required_bitmap_pages(raw_pages);
            if raw_pages <= bm_pages.saturating_add(16) {
                continue;
            }
            zero_frames_run(hhdm, base, bm_pages as usize);
            let usable_base = base + (u64::from(bm_pages) << 12);
            if let Ok(zidx) = state
                .controller
                .pool_mut()
                .register_zone(usable_base, raw_pages - bm_pages)
            {
                state.bitmap_va[zidx] = hhdm.wrapping_add(base);
            }
        }
        let total = state.controller.pool().total_pages();
        if total > 0 {
            for (dom, num) in [(DOMAIN_CONSOLE, 5u32), (DOMAIN_GOV, 3u32)] {
                let q = ((total >> 3) * num)
                    .max(MEM_POOL_MIN_DOMAIN_QUOTA_PAGES)
                    .min(total);
                let _ = state.controller.pool_mut().set_domain_quota(dom, q);
            }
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
    let mut bm = HhdmZoneBitmap {
        bitmap_va: &state.bitmap_va,
    };
    let res = state
        .controller
        .pool_mut()
        .alloc_contiguous_for(&mut bm, domain_id, count);
    let mut esc_detail = 0u32;
    if let Ok(base) = res {
        let used = state.controller.pool().used_pages();
        if used > state.peak_pages {
            state.peak_pages = used;
        }
        zero_frames_run(hhdm, base.0, count);
        let lvl = state.controller.pool().pressure_level();
        if state.compaction.check_pressure_escalation(lvl) {
            let crit = lvl == os_abi::ports::MemoryPressureLevel::Critical;
            let vslot = state.controller.leak_detector().highest_ring2_slot_u8(crit);
            esc_detail = (2u32 + u32::from(crit)) | (u32::from(vslot) << 8);
        }
    }
    MEM_DOMAIN_LOCK.store(false, Ordering::Release);
    if esc_detail != 0 {
        crate::ipc::portal_bridge::push_domain_upcall(
            os_abi::upcall_abi::KernelUpcallKind::MemoryPressure,
            u32::from(domain_id),
            0,
            esc_detail,
        );
    }
    res
}

/// Allocate one zeroed 4 KiB physical frame charged against `domain_id`'s Ring 0 quota in O(1).
#[inline(never)]
pub fn alloc_zeroed_frame_for(domain_id: u16) -> Result<FrameId, KernelErrorCode> {
    alloc_contiguous_zeroed_frames_for(domain_id, 1)
}

/// Zero-scrub a 4 KiB physical frame BEFORE releasing it to the pool; quarantine on scrub failure.
#[cold]
#[inline(never)]
pub fn free_and_scrub_frame_for(domain_id: u16, frame: FrameId) -> bool {
    let state = acquire_mem_domain();
    let hhdm = state.hhdm_offset;
    let released = if zero_frame(hhdm, frame).is_ok() {
        let mut bm = HhdmZoneBitmap {
            bitmap_va: &state.bitmap_va,
        };
        let ok = state
            .controller
            .pool_mut()
            .free_frame_for(&mut bm, domain_id, frame, true);
        if ok {
            state.scrubbed_pages = state.scrubbed_pages.saturating_add(1);
        }
        ok
    } else {
        state.controller.pool_mut().record_quarantine();
        false
    };
    MEM_DOMAIN_LOCK.store(false, Ordering::Release);
    released
}

/// Record a physical frame permanently quarantined after unmap/DMA-revocation failure.
#[cold]
pub fn record_quarantined_frame() {
    let state = acquire_mem_domain();
    state.controller.pool_mut().record_quarantine();
    MEM_DOMAIN_LOCK.store(false, Ordering::Release);
}

/// Record completion of a Ring 0 zero-page folding / compaction pass.
#[cold]
pub fn record_compaction_pass(folded: u32) {
    let state = acquire_mem_domain();
    let after = state.controller.pool().pressure_level();
    state.compaction.record_pass(folded, after);
    MEM_DOMAIN_LOCK.store(false, Ordering::Release);
}

/// Track Ring 2 slot lifecycle inside `KernelMemoryController::leak_detector`
/// (`packed_meta == 0` clears the slot; otherwise `pid | (realm << 16) | (gen_id << 32)` arms tracking).
#[cold]
pub fn track_slot_lifecycle(slot_idx: usize, packed_meta: u64, pages: u32) {
    let state = acquire_mem_domain();
    state.controller.leak_detector_mut().track_slot_raw(
        slot_idx,
        packed_meta,
        pages,
        os_abi::constants::DEFAULT_DYNAMIC_SLOT_QUOTA_PAGES,
    );
    MEM_DOMAIN_LOCK.store(false, Ordering::Release);
}

/// Live physical frame usage (`in_use_dynamic_pages`) for Domain A fast status.
#[inline]
pub fn live_used_pages() -> u64 {
    let ptr = &raw const MEM_DOMAIN;
    // SAFETY: Single-core BSP read of `.bss` counter updated under `MEM_DOMAIN_LOCK`.
    unsafe { u64::from((*ptr).controller.pool().used_pages()) }
}

/// Store live page-pool telemetry into `KernelRuntimeTelemetry` words `11..15`, and when
/// `mem_event_kind != u8::MAX` publish one lock-free sample into Domain B `KernelMemMonitorRing`.
/// `packed_meta = surf_pages | (demand_mapped << 16) | (mem_event_kind << 32)`.
#[inline(never)]
pub fn store_pool_telemetry(
    rt: &os_abi::runtime_telemetry::KernelRuntimeTelemetry,
    facts: &crate::ipc::shm_io::BridgeInitFacts,
    tick: u64,
    packed_meta: u64,
) {
    let surf_pages = packed_meta as u16;
    let demand_mapped = (packed_meta >> 16) as u16;
    let mem_event_kind = (packed_meta >> 32) as u8;
    let ptr = &raw const MEM_DOMAIN;
    // SAFETY: Single-core BSP read of `.bss` pool accounting updated under `MEM_DOMAIN_LOCK`.
    unsafe {
        let st = &*ptr;
        let ps = st.controller.pool().stats();
        let peak = st.peak_pages.max(ps.used_pages);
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
                | (u64::from(ps.rescue_reserve_pages.min(u32::from(u16::MAX)) as u16) << 32)
                | (u64::from(ps.pressure as u8) << 48)
                | (u64::from(facts.iommu_units) << 56),
        );
        if mem_event_kind != u8::MAX && facts.portal_hhdm_va != 0 {
            let ring = &*(facts
                .portal_hhdm_va
                .wrapping_add(os_abi::constants::KERN_CONSOLE_SHM_MEM_MONITOR_OFF as u64)
                as *const os_abi::mem_monitor::KernelMemMonitorRing);
            let committed = (facts.mem_committed_pages as u32).wrapping_add(ps.used_pages);
            let peak_total = (facts.mem_committed_pages as u32).wrapping_add(peak);
            ring.record_raw_sample(
                tick,
                u64::from(committed)
                    | (u64::from(ps.used_pages.min(u32::from(u16::MAX)) as u16) << 32)
                    | (u64::from(surf_pages) << 48),
                u64::from(demand_mapped)
                    | (u64::from(st.scrubbed_pages as u16) << 16)
                    | (u64::from(peak_total) << 32),
                (facts.mem_total_pages & 0xFFFF_FFFF) | (u64::from(mem_event_kind) << 32),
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
