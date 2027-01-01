//! Thin Ring 0 hardware glue around `os_tcb::mm::DynamicZonePool` and `MemoryCompactionEngine`
//! (`#![cfg(target_os = "none")]`).
//!
//! Removes the fixed 1024-page (4 MiB) pool cap by self-hosting zone bitmaps in HHDM physical RAM,
//! scaling domain quotas proportionally from hardware-probed RAM, enforcing Zero-on-Free +
//! quarantine, emitting `MemoryPressure` upcalls, and folding all-zero user demand pages.

#![cfg(target_os = "none")]

use core::sync::atomic::{AtomicBool, Ordering};

use os_abi::arch_port::FrameId;
use os_abi::constants::{
    DOMAIN_COMPOSITOR, DOMAIN_CONSOLE, DOMAIN_GOV, MEM_POOL_MIN_DOMAIN_QUOTA_PAGES,
};
use os_abi::error::KernelErrorCode;
use os_arch_x86_64::paging::zero_frame_ok;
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
        let _ = zero_frame_ok(hhdm, FrameId(base + ((i as u64) << 12)));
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
            let q0 = ((total >> 3) * 5)
                .max(MEM_POOL_MIN_DOMAIN_QUOTA_PAGES)
                .min(total);
            let q1 = ((total >> 3) * 3)
                .max(MEM_POOL_MIN_DOMAIN_QUOTA_PAGES)
                .min(total);
            let _ = state
                .controller
                .pool_mut()
                .set_domain_quota(DOMAIN_CONSOLE, q0);
            let _ = state.controller.pool_mut().set_domain_quota(DOMAIN_GOV, q1);
            let _ = state
                .controller
                .pool_mut()
                .set_domain_quota(DOMAIN_COMPOSITOR, q1);
        }
    }
}

/// Allocate `count` physically contiguous zeroed 4 KiB frames charged against `domain_id` (`0` on failure).
#[cold]
#[inline(never)]
pub fn alloc_contiguous_zeroed_frames_phys(domain_id: u16, count: usize) -> u64 {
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
    let phys = if let Ok(base) = res {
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
        base.0
    } else {
        0
    };
    MEM_DOMAIN_LOCK.store(false, Ordering::Release);
    if esc_detail != 0 {
        crate::ipc::portal_bridge::push_domain_upcall(
            os_abi::upcall_abi::KernelUpcallKind::MemoryPressure,
            u32::from(domain_id),
            0,
            esc_detail,
        );
    }
    phys
}

/// Allocate one zeroed 4 KiB physical frame charged against `domain_id`'s Ring 0 quota in O(1) (`0` on failure).
#[inline]
pub fn alloc_zeroed_frame_phys(domain_id: u16) -> u64 {
    alloc_contiguous_zeroed_frames_phys(domain_id, 1)
}

/// Allocate one zeroed 4 KiB physical frame charged against `domain_id`'s Ring 0 quota in O(1).
#[inline(never)]
pub fn alloc_zeroed_frame_for(domain_id: u16) -> Result<FrameId, KernelErrorCode> {
    let phys = alloc_zeroed_frame_phys(domain_id);
    if phys != 0 {
        Ok(FrameId(phys))
    } else {
        Err(KernelErrorCode::QuotaExceeded)
    }
}

/// Zero-scrub a 4 KiB physical frame BEFORE releasing it to the pool; quarantine on scrub failure.
#[cold]
#[inline(never)]
pub fn free_and_scrub_frame_for(domain_id: u16, frame: FrameId) -> bool {
    let state = acquire_mem_domain();
    let hhdm = state.hhdm_offset;
    let released = if zero_frame_ok(hhdm, frame) {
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

/// Unified Ring 0 physical memory pool & leak-detector accounting (`0 B .data`, `.bss`-hosted).
/// `kind` packed in byte 1 of `slot_kind_realm_pid`: `1` = Spawn, `2` = Reap, `3` = Compact, `4` = periodic leak sample.
#[cold]
#[inline(never)]
pub fn on_slot_mem_transition(
    slot_kind_realm_pid: u64,
    pages: u32,
    gen_id: u32,
    tick_lo: u32,
) -> u8 {
    let slot_idx = (slot_kind_realm_pid & 0xFF) as usize;
    let kind = ((slot_kind_realm_pid >> 8) & 0xFF) as u8;
    let pid = ((slot_kind_realm_pid >> 16) & 0xFFFF) as u16;

    let is_sample = kind == 4;
    let state = acquire_mem_domain();
    let is_compact = kind == 3;
    let ld = state.controller.leak_detector_mut();
    let verdict = if is_compact {
        0
    } else if is_sample {
        ld.observe_sample(slot_idx, pages, 0) as u8
    } else {
        let meta = if kind == 1 {
            ((slot_kind_realm_pid >> 16) & 0x00FF_FFFF) | (u64::from(gen_id) << 32)
        } else {
            0
        };
        ld.track_slot_raw(
            slot_idx,
            meta,
            pages,
            os_abi::constants::DEFAULT_DYNAMIC_SLOT_QUOTA_PAGES,
        );
        0
    };
    let total_pages = state.controller.pool().total_pages();
    let used_pages = state.controller.pool().used_pages();
    let quar_pages = state.controller.pool().quarantined_pages();
    let scrub_pages = state.scrubbed_pages;
    MEM_DOMAIN_LOCK.store(false, Ordering::Release);

    if !is_sample || verdict >= 2 {
        // DiagSiteId codes: R0MemLeakSuspected=0x0101, Quarantine=0x0102, Spawn=0x0103, Reap=0x0104, Compact=0x0106.
        let site: u16 = 0x0100
            | u16::from(if is_sample {
                verdict.wrapping_sub(1)
            } else if is_compact {
                6
            } else {
                2u8.wrapping_add(kind)
            });
        let lw = [
            u64::from(used_pages) | (u64::from(total_pages.saturating_sub(used_pages)) << 32),
            u64::from(pages) | (u64::from(gen_id) << 32),
            u64::from(total_pages)
                | (u64::from(quar_pages as u16) << 32)
                | (u64::from(scrub_pages as u16) << 48),
            u64::from(pid)
                | (u64::from(site) << 16)
                | (u64::from(slot_idx as u8) << 32)
                | (u64::from(kind) << 40)
                | (u64::from(verdict) << 48),
            0,
        ];
        let _ =
            crate::ipc::rescue_io::emit_gos1_raw(4u64 | (1u64 << 8) | (32u64 << 16), tick_lo, &lw);
        if is_sample {
            crate::ipc::portal_bridge::push_domain_upcall(
                os_abi::upcall_abi::KernelUpcallKind::MemoryPressure,
                u32::from(DOMAIN_CONSOLE),
                pid,
                u32::from(verdict) | ((slot_idx as u32) << 8),
            );
        }
    }
    if !is_sample {
        crate::ipc::portal_bridge::record_mem_event(if kind == 1 {
            os_abi::mem_monitor::KernelMemEventKind::Spawn
        } else if is_compact {
            os_abi::mem_monitor::KernelMemEventKind::GcReclaim
        } else {
            os_abi::mem_monitor::KernelMemEventKind::Reap
        });
    }
    verdict
}

/// Live physical frame usage (`in_use_dynamic_pages`) for Domain A fast status.
#[inline]
pub fn live_used_pages() -> u64 {
    let ptr = &raw const MEM_DOMAIN;
    // SAFETY: Single-core BSP read of `.bss` counter updated under `MEM_DOMAIN_LOCK`.
    unsafe { u64::from((*ptr).controller.pool().used_pages()) }
}

/// Live free physical pages available for dynamic adaptive swapchain allocation.
#[inline]
pub fn live_free_pages() -> u32 {
    let ptr = &raw const MEM_DOMAIN;
    // SAFETY: Single-core BSP read of `.bss` pool counters updated under `MEM_DOMAIN_LOCK`.
    unsafe {
        let p = (*ptr).controller.pool();
        p.total_pages()
            .saturating_sub(p.used_pages())
            .saturating_sub(p.quarantined_pages())
    }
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
        rt.store_word(27, u64::from(ps.quarantined_pages));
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
