//! Ultra-compact Ring 0 dynamic CPL3 process instantiation & Zero-on-Free reclamation (`#![cfg(target_os = "none")]`).
//!
//! Responsibilities & invariants:
//! - Validates the external `GEX2` boot image catalog (header CRC32C, non-overlapping entries,
//!   and explicit target-realm matching).
//! - Allocates Ring 1's exclusive 256 KiB `TrustedOverlaySurface` (`SYSD` only; R2 UNMAPPED)
//!   and the unified 96 KiB `GFA1` shared font atlas (`FONTD` RW+NX; `SYSD`/`COMPD`/GUI RO+NX).
//! - Spawns isolated per-process PML4 address spaces with zero-initialized private portals,
//!   chained `ProcessPageLedger` tracking, and targeted PCID / multi-CPU TLB shootdown on reap.
//! - Quarantines physical frames permanently if remote TLB shootdown ever times out.

#![cfg(target_os = "none")]

use os_abi::arch_port::FrameId;
use os_abi::boot_image_catalog::{
    ABI_EXT_CATALOG_MAGIC, BootImageEntry, EXT_CATALOG_PROTO_V1, ExternalBootCatalogHeader,
};
use os_abi::boot_info::KernelBootInfo;
use os_abi::client_mailbox::{
    ClientControlMailbox, MAILBOX_WIN_FLAG_FOCUSED, MAILBOX_WIN_FLAG_WINDOWED,
};
use os_abi::constants::{
    ABI_PAGE_BYTES, CLIENT_PORTAL_PRIV_BASE_OFFSET, CLIENT_PORTAL_PRIV_HEADER_PAGES,
    DEFAULT_DYNAMIC_SLOT_QUOTA_PAGES, DOMAIN_CONSOLE, DYNAMIC_USER_PID_BASE,
    KERN_BOOT_FLAG_DESKTOP_SESSION, KERN_CONSOLE_SHM_CLIENT_MAILBOX_OFF,
    KERN_CONSOLE_SHM_HEARTBEAT_OFF, KERN_DAEMON_PORTAL_PAGES, KERN_DAEMON_PORTAL_VA,
    KERN_RING1_CLIENT_PORTAL_BASE_VA, KERN_RING1_CLIENT_PORTAL_STRIDE, KERN_USER_CONSOLE_SHM_VA,
    MEM_COMPACT_MAX_CALL_PAGES, RING1_CLIENT_PORTAL_ALIAS_PAGES,
};
use os_abi::operation_abi::ProcessRealm;
use os_abi::stream_abi::StreamRenderHeartbeat;
use os_abi::syscall_abi::{
    PROC_LIFECYCLE_SUBOP_CLOCK_CTL, PROC_LIFECYCLE_SUBOP_COMPACT_MEM,
    PROC_LIFECYCLE_SUBOP_QUERY_EXIT, PROC_LIFECYCLE_SUBOP_REAP_SLOT,
    PROC_LIFECYCLE_SUBOP_SET_FOCUS, PROC_LIFECYCLE_SUBOP_SPAWN_IMAGE,
    PROC_LIFECYCLE_SUBOP_TERMINATE_SLOT,
};
use os_arch_x86_64::cpu::write_cr3_with_pcid;
use os_arch_x86_64::trap::TrapFrame;
use os_arch_x86_64::user_vspace::{PortalPrivSpec, spawn_user_image_vspace_raw};
use os_tcb::mm::{LedgerOverflowAccess, ProcessPageLedger};
use os_tcb::sched::{
    ProcessSlotCold, ProcessSlotHot, ProcessSlotState, SLOT_GPUDRV, SLOT_INPUTDRV, SLOT_SYSD,
};

use crate::ipc::portal_bridge as console_bridge;
use crate::mm::{demand_paging, mem_domain};
use crate::proc::cpl3_table::{Cpl3ProcessTable, MAX_CPL3_SLOTS, write_initial_user_frame};

const INLINE_LEDGER_CAP: usize = 64;
const _: () = assert!(KERN_DAEMON_PORTAL_VA == KERN_USER_CONSOLE_SHM_VA);

struct HhdmLedgerAccess(u64);

impl LedgerOverflowAccess for HhdmLedgerAccess {
    #[inline(always)]
    fn read_word(&self, page_phys: u64, word_idx: usize) -> u64 {
        let va = self
            .0
            .wrapping_add(page_phys)
            .wrapping_add((word_idx as u64) * 8);
        // SAFETY: `page_phys` is a dedicated 4 KiB overflow ledger page mapped under HHDM.
        unsafe { core::ptr::read(va as *const u64) }
    }

    #[inline(always)]
    fn write_word(&mut self, page_phys: u64, word_idx: usize, val: u64) {
        let va = self
            .0
            .wrapping_add(page_phys)
            .wrapping_add((word_idx as u64) * 8);
        // SAFETY: `page_phys` is a dedicated 4 KiB overflow ledger page mapped RW under HHDM.
        unsafe { core::ptr::write(va as *mut u64, val) }
    }
}

#[cold]
#[inline(never)]
fn spawn_child_alloc_frame() -> Result<FrameId, os_abi::error::KernelErrorCode> {
    let lc = crate::proc::context_switch::proc_lifecycle_mut();
    let slot_idx = lc.spawn_alloc_slot & (MAX_CPL3_SLOTS - 1);
    let ledger = &mut lc.ledgers[slot_idx];
    let dom = ledger.domain_id;
    let f_phys = mem_domain::alloc_zeroed_frame_phys(dom);
    if f_phys == 0 {
        return Err(os_abi::error::KernelErrorCode::QuotaExceeded);
    }
    let f = FrameId(f_phys);
    let mut acc = HhdmLedgerAccess(mem_domain::hhdm_offset());
    if let Err(e) = ledger.push_chained(f, &mut acc, mem_domain::alloc_zeroed_frame_for) {
        let _ = mem_domain::free_and_scrub_frame_for(dom, f);
        return Err(e);
    }
    Ok(f)
}

pub(crate) struct ProcLifecycleState {
    pub(crate) desktop_boot_session: bool,
    pub(crate) next_pid: u16,
    pub(crate) ext_catalog_count: u16,
    pub(crate) spawn_alloc_slot: usize,
    pub(crate) ext_catalog_va: u64,
    pub(crate) font_ro_atlas_phys: u64,
    pub(crate) ledgers: [ProcessPageLedger<INLINE_LEDGER_CAP>; MAX_CPL3_SLOTS],
}

/// Validate and bind the single canonical external read-only `GEX2` boot image catalog
/// after `scan_usable_mem` verified `[verified_ext_phys, +max_pages * 4096)` lies exclusively in reserved RAM.
#[cold]
pub fn init_boot_image_catalog(boot_info: &KernelBootInfo, verified_ext_phys: u64, max_pages: u8) {
    let lc = crate::proc::context_switch::proc_lifecycle_mut();
    lc.next_pid = DYNAMIC_USER_PID_BASE;
    lc.desktop_boot_session = (boot_info.boot_flags & KERN_BOOT_FLAG_DESKTOP_SESSION) != 0;
    if verified_ext_phys == 0 || max_pages == 0 {
        return;
    }
    let region_bytes = usize::from(max_pages) << 12;
    let va = boot_info.hhdm_offset.wrapping_add(verified_ext_phys);
    // SAFETY: `ext_phys` was verified 4 KiB-aligned inside `RESERVED`/`FW_RESERVED` memory and mapped in HHDM.
    let hdr = unsafe { &*(va as *const ExternalBootCatalogHeader) };
    let active = 64usize + usize::from(hdr.entry_count) * 80usize;
    let total = hdr.total_bytes as usize;
    if hdr.magic == ABI_EXT_CATALOG_MAGIC
        && (u64::from(hdr.protocol_ver ^ EXT_CATALOG_PROTO_V1)
            | u64::from(hdr.header_bytes ^ 64)
            | u64::from(hdr.entry_stride ^ 80)
            | u64::from(hdr.max_pages ^ u16::from(max_pages))
            | u64::from(hdr.reserved0)
            | u64::from(hdr.reserved1)
            | hdr.reserved2[0]
            | hdr.reserved2[1]
            | hdr.required_caps_mask)
            == 0
        && total >= active
        && total <= region_bytes
    {
        // SAFETY: `total >= 64` and `total <= region_bytes` within verified immutable HHDM page.
        let (head, tail) = unsafe {
            (
                core::slice::from_raw_parts(va as *const u8, 40),
                core::slice::from_raw_parts((va + 44) as *const u8, total - 44),
            )
        };
        if os_abi::codec::crc32c_update(os_abi::codec::crc32c_update(0, head), tail)
            == hdr.header_and_entries_crc32c
        {
            let mut seen = 0u64;
            let n = usize::from(hdr.entry_count);
            let base = va.wrapping_add(64) as *const BootImageEntry;
            let mut j = 0usize;
            while j < n {
                // SAFETY: `active <= total <= region_bytes` covers `n` aligned `BootImageEntry`s.
                let ent = unsafe { &*base.add(j) };
                let bit = 1u64 << (ent.image_id & 63);
                if !ent.is_valid_entry() || ent.image_id >= 64 || (seen & bit) != 0 {
                    return;
                }
                seen |= bit;
                j += 1;
            }
            lc.ext_catalog_va = va;
            lc.ext_catalog_count = hdr.entry_count;
            crate::ipc::rescue_io::write_com1_u64(
                b"OS_KERNEL_GEX2_N=",
                u64::from(hdr.entry_count),
                2,
            );
            crate::boot::arch_bringup::log_com1("\n");
        }
    }
}

#[cold]
fn lookup_catalog_entry(lc: &ProcLifecycleState, image_id: u16) -> Option<&'static BootImageEntry> {
    if lc.ext_catalog_va == 0 {
        return None;
    }
    let n = usize::from(lc.ext_catalog_count);
    let base = lc.ext_catalog_va.wrapping_add(64) as *const BootImageEntry;
    let mut i = 0usize;
    while i < n {
        // SAFETY: Verified immutable external catalog holds `n` contiguous 8-byte aligned `BootImageEntry`s.
        let ent = unsafe { &*base.add(i) };
        if ent.image_id == image_id {
            return Some(ent);
        }
        i += 1;
    }
    None
}

#[inline]
#[must_use]
pub fn is_desktop_boot_session() -> bool {
    crate::proc::context_switch::proc_lifecycle_mut().desktop_boot_session
}

/// Allocate and map Ring 1's exclusive 256 KiB `TrustedOverlaySurface` strictly into `sysd_pml4`,
/// plus the unified 96 KiB `GFA1` shared font atlas (`RO+NX` into `sysd_pml4` & boot `console_pml4`).
#[cold]
pub fn init_ring1_trusted_overlay(sysd_pml4: u64, console_pml4: u64) {
    let hhdm = mem_domain::hhdm_offset();
    let pages = os_abi::constants::KERN_RING1_TRUSTED_OVERLAY_PAGES;
    let base_phys =
        mem_domain::alloc_contiguous_zeroed_frames_phys(os_abi::constants::DOMAIN_GOV, pages);
    if base_phys == 0 {
        return;
    }
    let ro = u32::from(os_abi::constants::KERN_PAGE_PERM_READ);
    let rw =
        u32::from(os_abi::constants::KERN_PAGE_PERM_READ | os_abi::constants::KERN_PAGE_PERM_WRITE);
    if crate::drivers::vtd_blk::map_run_kernel(
        sysd_pml4,
        os_abi::constants::KERN_RING1_TRUSTED_OVERLAY_VA,
        base_phys,
        (pages as u32) | (rw << 16),
    ) {
        console_bridge::register_trusted_overlay(hhdm.wrapping_add(base_phys));
    }
    let font_pages = os_abi::constants::KERN_ASSET_FONT_RO_PAGES;
    let font_phys =
        mem_domain::alloc_contiguous_zeroed_frames_phys(os_abi::constants::DOMAIN_GOV, font_pages);
    if font_phys != 0 {
        let ro_spec = (font_pages as u32) | (ro << 16);
        let mapped_sysd = crate::drivers::vtd_blk::map_run_kernel(
            sysd_pml4,
            os_abi::constants::KERN_ASSET_FONT_RO_VA,
            font_phys,
            ro_spec,
        );
        let mapped_con = console_pml4 == 0
            || crate::drivers::vtd_blk::map_run_kernel(
                console_pml4,
                os_abi::constants::KERN_ASSET_FONT_RO_VA,
                font_phys,
                ro_spec,
            );
        if mapped_sysd && mapped_con {
            crate::proc::context_switch::proc_lifecycle_mut().font_ro_atlas_phys = font_phys;
            let pva = console_bridge::portal_hhdm_va();
            if pva != 0 {
                // SAFETY: `pva` is Ring 0's RW HHDM alias of Domain A Page 0 before CPL3 execution.
                unsafe {
                    let hdr = &mut *(pva as *mut os_abi::compositor_abi::ConsoleShmPortalHeader);
                    hdr.boot_mode_flags |=
                        os_abi::compositor_abi::CONSOLE_PORTAL_FLAG_FONT_ATLAS_RO;
                    *hdr = hdr.seal();
                }
            }
        }
    }
    // Pre-wire all 16 per-slot Ring 1 client-portal alias leaf PT pages once at cold boot so
    // runtime Spawn -> Reap cycles incur 0 lazy sysd_pml4 PT allocations (exact 0-page drift).
    let mut slot = 0usize;
    while slot < MAX_CPL3_SLOTS {
        let alias_va = KERN_RING1_CLIENT_PORTAL_BASE_VA
            .wrapping_add((slot as u64).wrapping_mul(KERN_RING1_CLIENT_PORTAL_STRIDE));
        if crate::drivers::vtd_blk::map_run_kernel(
            sysd_pml4,
            alias_va,
            base_phys,
            1u32 | (rw << 16),
        ) {
            crate::drivers::vtd_blk::unmap_pages_kernel(sysd_pml4, alias_va, 1);
        }
        slot += 1;
    }
}

/// Immediately invalidate `SLOT_SYSD`'s TLB after mutating `sysd_pml4` while executing in `SYSD`.
#[cold]
#[inline(never)]
pub(crate) fn flush_sysd_tlb_now(sysd_pml4: u64, sysd_asid: u16, pcid_enabled: bool) {
    if sysd_pml4 == 0 {
        return;
    }
    let pcid = if pcid_enabled { sysd_asid } else { 0 };
    // SAFETY: `sysd_pml4` is the active validated Ring 1 PML4 root; reloading CR3 with `no_flush=false`
    // flushes stale entries for the current `SLOT_SYSD` before `SYSRET`.
    unsafe {
        write_cr3_with_pcid(sysd_pml4, pcid, false);
    }
}

#[cold]
#[inline(never)]
fn quarantine_frame_on_tlb_timeout(_dom: u16, _frame: FrameId) -> bool {
    mem_domain::record_quarantined_frame();
    false
}

#[cold]
#[inline(never)]
fn reclaim_slot_alias_and_ledger(
    st: &mut Cpl3ProcessTable<MAX_CPL3_SLOTS>,
    lc: &mut ProcLifecycleState,
    slot_idx: usize,
    reaped_asid: u16,
) -> usize {
    let sysd_pml4 = st.hot[SLOT_SYSD].root_table_phys;
    let sysd_asid = st.hot[SLOT_SYSD].asid;
    let hhdm = mem_domain::hhdm_offset();
    let ledger = &mut lc.ledgers[slot_idx & (MAX_CPL3_SLOTS - 1)];
    crate::drivers::vtd_blk::unmap_pages_kernel(
        sysd_pml4,
        ledger.ring1_portal_va,
        usize::from(ledger.ring1_portal_pages),
    );
    st.flush_slot_mask |= 1u64 << (SLOT_SYSD as u32);
    flush_sysd_tlb_now(sysd_pml4, sysd_asid, st.pcid_enabled);
    let target_cpus =
        st.vspace_cpu_masks[slot_idx & (MAX_CPL3_SLOTS - 1)] | st.vspace_cpu_masks[SLOT_SYSD];
    st.vspace_cpu_masks[slot_idx & (MAX_CPL3_SLOTS - 1)] = 0;
    // If `SLOT_SYSD` ever executed remotely, invalidate all PCIDs (`pcid = 0`) so its unmapped
    // `ring1_portal_va` alias is also evicted; otherwise target strictly the reaped slot's `asid`.
    let slot_pcid = if (st.vspace_cpu_masks[SLOT_SYSD] & !1u64) != 0 || !st.pcid_enabled {
        0
    } else {
        reaped_asid
    };
    let acc = HhdmLedgerAccess(hhdm);
    let free_fn: fn(u16, FrameId) -> bool =
        if crate::boot::smp::shootdown_target_cpus(target_cpus, 0, slot_pcid) {
            mem_domain::free_and_scrub_frame_for
        } else {
            quarantine_frame_on_tlb_timeout
        };
    crate::boot::smp::dispatch_ap_work_wakeup((slot_idx & 7) as u16);
    ledger.drain_all_chained(&acc, free_fn)
}

#[cold]
#[inline(never)]
fn spawn_from_image(
    st: &mut Cpl3ProcessTable<MAX_CPL3_SLOTS>,
    lc: &mut ProcLifecycleState,
    frame: &TrapFrame,
) -> u64 {
    let image_id = frame.rsi as u16;
    let is_drv_gpu_img = image_id == os_abi::boot_image_catalog::BOOT_IMAGE_ID_GPUDRV;
    let is_drv_inp_img = image_id == os_abi::boot_image_catalog::BOOT_IMAGE_ID_INPUTDRV;
    let Some(realm) = ProcessRealm::from_u8((frame.rsi >> 16) as u8).filter(|r| {
        r.is_ring2_user()
            || *r == ProcessRealm::SystemDaemon
            || (*r == ProcessRealm::DriverHost && (is_drv_inp_img || is_drv_gpu_img))
    }) else {
        return u64::MAX;
    };
    let Some(entry) = lookup_catalog_entry(lc, image_id) else {
        return u64::MAX;
    };
    let is_daemon = realm == ProcessRealm::SystemDaemon;
    let is_drv = realm == ProcessRealm::DriverHost;
    let is_drv_gpu = is_drv && is_drv_gpu_img;
    let is_gui = !is_daemon && !is_drv;
    if (entry.default_realm == ProcessRealm::SystemDaemon as u8) != is_daemon
        || (entry.default_realm == ProcessRealm::DriverHost as u8) != is_drv
    {
        return u64::MAX;
    }
    let Some(slot_idx) = (if is_drv {
        let tgt = if is_drv_gpu {
            SLOT_GPUDRV
        } else {
            SLOT_INPUTDRV
        };
        (st.hot[tgt].root_table_phys == 0).then_some(tgt)
    } else {
        st.find_free_user_slot(((frame.rdx >> 16) & 0xFFFF) as usize)
    }) else {
        return u64::MAX;
    };
    let slot_idx = slot_idx & (MAX_CPL3_SLOTS - 1);
    let hhdm = mem_domain::hhdm_offset();
    let (domain_a_phys, surf_bytes, _) = console_bridge::boot_portal_geometry();
    if hhdm == 0 || domain_a_phys == 0 {
        return u64::MAX;
    }
    let (priv_pages, r1_pages, priv_spec) = if is_drv {
        (
            1usize,
            0u16,
            if is_drv_gpu {
                PortalPrivSpec::driver_gpu()
            } else {
                PortalPrivSpec::driver_input()
            },
        )
    } else if is_daemon {
        (
            KERN_DAEMON_PORTAL_PAGES - 1,
            KERN_DAEMON_PORTAL_PAGES as u16,
            PortalPrivSpec::headless_daemon(KERN_DAEMON_PORTAL_PAGES - 1),
        )
    } else {
        let pp =
            CLIENT_PORTAL_PRIV_HEADER_PAGES + (surf_bytes as usize).div_ceil(ABI_PAGE_BYTES).max(1);
        (
            pp,
            RING1_CLIENT_PORTAL_ALIAS_PAGES,
            PortalPrivSpec::gui_client(pp),
        )
    };
    let dom = if entry.domain_id != 0 {
        entry.domain_id
    } else {
        DOMAIN_CONSOLE
    };
    if priv_pages > DEFAULT_DYNAMIC_SLOT_QUOTA_PAGES as usize {
        return u64::MAX;
    }
    let priv_base_phys = mem_domain::alloc_contiguous_zeroed_frames_phys(dom, priv_pages);
    if priv_base_phys == 0 {
        return u64::MAX;
    }
    let priv_base = FrameId(priv_base_phys);
    let r1_va = if is_drv {
        0
    } else {
        KERN_RING1_CLIENT_PORTAL_BASE_VA
            .wrapping_add((slot_idx as u64).wrapping_mul(KERN_RING1_CLIENT_PORTAL_STRIDE))
    };
    let sysd_pml4 = st.hot[SLOT_SYSD].root_table_phys;
    let ledger = &mut lc.ledgers[slot_idx];
    ledger.domain_id = dom;
    ledger.ring1_portal_va = r1_va;
    ledger.ring1_portal_pages = r1_pages;
    ledger.set_contiguous_range(priv_base.0, priv_pages as u16);
    lc.spawn_alloc_slot = slot_idx;
    let pid = lc.next_pid.max(DYNAMIC_USER_PID_BASE);
    lc.next_pid = pid.wrapping_add(1).max(DYNAMIC_USER_PID_BASE);
    let priv_hhdm_va = hhdm.wrapping_add(priv_base.0);
    let pml4 = spawn_user_image_vspace_raw(
        &[
            hhdm,
            st.kernel_pml4_phys,
            sysd_pml4,
            domain_a_phys,
            priv_base.0,
            priv_spec.raw() as u64,
            r1_va,
        ],
        entry,
        spawn_child_alloc_frame,
        crate::drivers::vtd_blk::alloc_kernel_frame,
    );
    let drv_bound = if is_drv_gpu {
        crate::drivers::vtd_gpu::bind_gpudrv_grant(pml4, priv_hhdm_va)
    } else if is_drv {
        crate::drivers::vtd_blk::bind_inputdrv_grant(pml4, priv_hhdm_va) != 0
    } else {
        true
    };
    let font_bound = if pml4 != 0 && lc.font_ro_atlas_phys != 0 {
        let is_fontd = image_id == os_abi::boot_image_catalog::BOOT_IMAGE_ID_FONTD;
        let is_compd = image_id == os_abi::boot_image_catalog::BOOT_IMAGE_ID_COMPD;
        if is_fontd || is_gui || is_compd {
            let perm = if is_fontd {
                u32::from(
                    os_abi::constants::KERN_PAGE_PERM_READ
                        | os_abi::constants::KERN_PAGE_PERM_WRITE,
                )
            } else {
                u32::from(os_abi::constants::KERN_PAGE_PERM_READ)
            };
            crate::drivers::vtd_blk::map_run_kernel(
                pml4,
                os_abi::constants::KERN_ASSET_FONT_RO_VA,
                lc.font_ro_atlas_phys,
                (os_abi::constants::KERN_ASSET_FONT_RO_PAGES as u32) | (perm << 16),
            )
        } else {
            true
        }
    } else {
        true
    };
    let instance_gen = if pml4 != 0
        && drv_bound
        && font_bound
        && (!is_gui || console_bridge::register_client_portal(pid, priv_hhdm_va))
    {
        st.exit_latch.arm_slot_generation(slot_idx).unwrap_or(0)
    } else {
        0
    };
    if instance_gen == 0 {
        let _ = reclaim_slot_alias_and_ledger(st, lc, slot_idx, 0);
        return u64::MAX;
    }
    let stack_top = entry
        .stack_guard_va
        .wrapping_add((u64::from(entry.stack_pages) + 1) << 12)
        - 16;
    st.hot[slot_idx] = ProcessSlotHot {
        root_table_phys: pml4,
        vtime_ticks: 0,
        slice_ticks: 0,
        domain_id: u32::from(dom),
        asid: (slot_idx as u16) + 1,
        pid,
        state: ProcessSlotState::Runnable,
        sched_class: u8::from(is_gui),
        quantum_ticks: 2,
        realm: realm as u8,
    };
    let c = &mut st.cold[slot_idx];
    *c = ProcessSlotCold::EMPTY;
    let portal_va = if is_drv_gpu {
        os_abi::constants::KERN_DRV_GPU_SHM_VA
    } else if is_drv {
        os_abi::constants::KERN_DRV_INPUT_SHM_VA
    } else {
        KERN_USER_CONSOLE_SHM_VA
    };
    (c.entry_vaddr, c.stack_top_vaddr, c.shm_portal_vaddr) =
        (entry.entry_vaddr, stack_top, portal_va);
    let committed = lc.ledgers[slot_idx].len() as u32;
    (c.committed_pages, c.quota_pages) = (committed, DEFAULT_DYNAMIC_SLOT_QUOTA_PAGES);
    let unit =
        os_abi::service_identity::CanonicalUnitId::from_boot_image_and_realm(image_id, realm);
    st.set_slot_identity(slot_idx, unit, 0);
    // Assign a fresh monotonic 12-bit hardware PCID (`PcidPool`) for this newly instantiated
    // address space so recycled process slots never inherit stale TLB translations.
    let _ = st.assign_fresh_pcid(slot_idx);
    write_initial_user_frame(&mut st.saved_frames[slot_idx], &st.ctrl.cold[slot_idx]);
    crate::proc::cpl3_table::init_clean_xsave_area(&mut st.saved_xsave[slot_idx]);
    st.flush_slot_mask |= (1u64 << (slot_idx as u32)) | (1u64 << (SLOT_SYSD as u32));
    flush_sysd_tlb_now(sysd_pml4, st.hot[SLOT_SYSD].asid, st.pcid_enabled);
    if is_gui {
        let client_va = priv_hhdm_va.wrapping_sub(CLIENT_PORTAL_PRIV_BASE_OFFSET);
        let wflags = MAILBOX_WIN_FLAG_FOCUSED
            | if realm == ProcessRealm::UserApplication {
                MAILBOX_WIN_FLAG_WINDOWED
            } else {
                0
            };
        // SAFETY: `priv_base` is a freshly allocated contiguous zeroed private portal (`>= 15` pages) under HHDM.
        unsafe {
            let hb = &*(client_va.wrapping_add(KERN_CONSOLE_SHM_HEARTBEAT_OFF as u64)
                as *const StreamRenderHeartbeat);
            hb.render_epoch
                .store(1, core::sync::atomic::Ordering::Release);
            hb.watchdog_requested_epoch
                .store(1, core::sync::atomic::Ordering::Release);
            (&*(client_va.wrapping_add(KERN_CONSOLE_SHM_CLIENT_MAILBOX_OFF as u64)
                as *const ClientControlMailbox))
                .init_viewport_raw(pid, instance_gen, frame.r10, u32::from(wflags));
        }
        let _vma_ok = demand_paging::register_user_scratch_vma(slot_idx, dom);
        let _ = st.set_window_focus_slot(slot_idx);
    }
    let _ = mem_domain::on_slot_mem_transition(
        (slot_idx as u64) | (1u64 << 8) | (u64::from(pid) << 16) | (u64::from(realm as u8) << 32),
        committed,
        instance_gen,
        st.timer_irq_count as u32,
    );
    crate::boot::smp::dispatch_ap_work_wakeup((slot_idx & 7) as u16);
    u64::from(pid) | ((slot_idx as u64) << 16) | (u64::from(instance_gen) << 32)
}

/// Dispatch Ring 1-only `ClosedSyscallOp::ProcLifecycleOp` (#17).
///
/// Sub-operations handled:
/// - `PROC_LIFECYCLE_SUBOP_EMIT_GOS1`: emit a structured binary telemetry frame to COM2.
/// - `PROC_LIFECYCLE_SUBOP_CLOCK_CTL`: apply bounded Ring 1 SNTPv4/RTC clock control update.
/// - `PROC_LIFECYCLE_SUBOP_SPAWN_IMAGE`: instantiate a validated `GEX2` image in a free slot.
/// - `PROC_LIFECYCLE_SUBOP_TERMINATE_SLOT` / `REAP_SLOT`: generation-checked teardown & scrub.
/// - `PROC_LIFECYCLE_SUBOP_QUERY_EXIT` / `SET_FOCUS` / `COMPACT_MEM`: lifecycle & memory queries.
#[cold]
#[inline(never)]
pub fn handle_proc_lifecycle_op(
    st: &mut Cpl3ProcessTable<MAX_CPL3_SLOTS>,
    frame: &TrapFrame,
) -> u64 {
    if (frame.rdi & 0xFF) == os_abi::syscall_abi::PROC_LIFECYCLE_SUBOP_EMIT_GOS1 {
        return crate::ipc::rescue_io::emit_gos1_raw(
            frame.rdi >> 8,
            st.timer_irq_count as u32,
            &[frame.rsi, frame.rdx, frame.r10, frame.r8, frame.r9],
        );
    }
    if frame.rdi == PROC_LIFECYCLE_SUBOP_CLOCK_CTL {
        let va = console_bridge::portal_hhdm_va();
        if va == 0 {
            return u64::MAX;
        }
        // SAFETY: Domain A Page 0 `[3840..3904)` holds Ring 0's 64 B `AuthoritativeClockState`.
        let ok = unsafe {
            let clk = &*(va.wrapping_add(os_abi::constants::KERN_CONSOLE_SHM_CLOCK_STATE_OFF as u64)
                as *const os_abi::clock_abi::AuthoritativeClockState);
            clk.apply_ring1_control(
                core::arch::x86_64::_rdtsc(),
                frame.rsi,
                frame.rdx,
                frame.r10,
                frame.r8 as u32,
            )
        };
        return if ok { 0 } else { u64::MAX };
    }
    let lc = crate::proc::context_switch::proc_lifecycle_mut();
    let slot_idx = (frame.rsi & 0xFFFF) as usize;
    let (res, dag_kind) = match frame.rdi {
        PROC_LIFECYCLE_SUBOP_SPAWN_IMAGE => (
            spawn_from_image(st, lc, frame),
            Some(os_abi::op_dag::OpDagKind::ProcSpawn),
        ),
        PROC_LIFECYCLE_SUBOP_TERMINATE_SLOT | PROC_LIFECYCLE_SUBOP_REAP_SLOT => {
            if slot_idx == SLOT_SYSD || slot_idx >= MAX_CPL3_SLOTS {
                return u64::MAX;
            }
            let s_masked = slot_idx & (MAX_CPL3_SLOTS - 1);
            let h = st.hot[s_masked];
            let pid = h.pid;
            if frame.rdi == PROC_LIFECYCLE_SUBOP_TERMINATE_SLOT {
                if pid == 0 && h.root_table_phys == 0 {
                    return u64::MAX;
                }
                if frame.rdx > u64::from(u32::MAX) {
                    return u64::MAX;
                }
                let expected_gen = frame.rdx as u32;
                if expected_gen != 0 && st.exit_latch.slot_generation(slot_idx) != expected_gen {
                    return u64::MAX;
                }
                crate::proc::cpl3_table::release_user_slot_ephemeral(st, slot_idx, pid);
                let tick = st.timer_irq_count;
                let _ = st.latch_slot_exit_flag(
                    slot_idx,
                    pid,
                    h.domain_id,
                    (frame.rsi >> 16) as u16,
                    0,
                    tick,
                );
                st.hot[s_masked].state = ProcessSlotState::Empty;
                return 0;
            }
            let expected_gen = (frame.rsi >> 16) as u32;
            // Verify slot/generation match BEFORE any ephemeral or ledger teardown side effects!
            let Some((reaped_pid, _)) = st.teardown_slot(slot_idx, expected_gen) else {
                return u64::MAX;
            };
            crate::drivers::vtd_blk::revoke_blk_owner_slot(slot_idx, h.root_table_phys);
            crate::proc::cpl3_table::release_user_slot_ephemeral(st, slot_idx, reaped_pid);
            let freed = reclaim_slot_alias_and_ledger(st, lc, slot_idx, h.asid);
            let _ = mem_domain::on_slot_mem_transition(
                (slot_idx as u64) | (2u64 << 8) | (u64::from(reaped_pid) << 16),
                freed as u32,
                expected_gen,
                st.timer_irq_count as u32,
            );
            (freed as u64, Some(os_abi::op_dag::OpDagKind::ProcReap))
        }
        PROC_LIFECYCLE_SUBOP_QUERY_EXIT => {
            let m = st.exit_latch.pending_mask;
            return if m == 0 {
                0
            } else {
                let s = m.trailing_zeros() as usize;
                let rec = st.exit_latch.records[s & (MAX_CPL3_SLOTS - 1)];
                (s as u64)
                    | (u64::from(rec.pid) << 8)
                    | (u64::from(st.hot[s & (MAX_CPL3_SLOTS - 1)].realm) << 24)
                    | (u64::from(rec.generation) << 32)
            };
        }
        PROC_LIFECYCLE_SUBOP_SET_FOCUS => {
            let r = if frame.rsi == u64::MAX {
                st.cycle_window_focus_slot()
                    .map_or(0, |s| u64::from(st.hot[s & (MAX_CPL3_SLOTS - 1)].pid))
            } else if slot_idx < MAX_CPL3_SLOTS && st.set_window_focus_slot(slot_idx) {
                u64::from(st.hot[slot_idx & (MAX_CPL3_SLOTS - 1)].pid)
            } else {
                u64::MAX
            };
            (r, None)
        }
        PROC_LIFECYCLE_SUBOP_COMPACT_MEM => {
            let budget = (frame.rsi as usize).clamp(1, MEM_COMPACT_MAX_CALL_PAGES);
            let folded = demand_paging::fold_zero_pages_across_slots(st, budget);
            if folded > 0 {
                let _ = mem_domain::on_slot_mem_transition(
                    3u64 << 8,
                    folded as u32,
                    0,
                    st.timer_irq_count as u32,
                );
            }
            (
                u64::from(folded),
                Some(os_abi::op_dag::OpDagKind::MemCompact),
            )
        }
        _ => return u64::MAX,
    };
    if let Some(kind) = dag_kind {
        let edge = if res == u64::MAX {
            os_abi::op_dag::OpDagEdge::Rejected
        } else {
            os_abi::op_dag::OpDagEdge::Completed
        };
        crate::ipc::rescue_io::record_r0_dag(
            crate::ipc::rescue_io::pack_r0_dag_meta(kind, edge, slot_idx as u8, res as u16, 0),
            frame.rsi as u32,
            res,
            frame.rdi,
        );
    }
    res
}
