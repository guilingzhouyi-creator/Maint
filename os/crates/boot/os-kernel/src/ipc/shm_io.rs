//! Bare-metal HHDM SHM data-plane helpers for batched dirty-rect PAT-WC blits and lock-free
//! SPSC Ring 0 -> Ring 1 upcall publication (`#![cfg(target_os = "none")]`).

#![cfg(target_os = "none")]

use core::sync::atomic::{AtomicU32, Ordering};

use os_abi::compositor_abi::{ConsoleShmPortalHeader, SurfaceLeaseTable, clip_rect_against_lease};
use os_abi::console_shm::{
    CONSOLE_IPC_FLAG_NEEDS_TELEMETRY, ConsoleDirtyBatch, ConsoleIpcRequest, ConsoleLiveTelemetry,
    SHM_UPCALL_RING_CONS_TAIL_OFF, SHM_UPCALL_RING_DROPPED_OFF, SHM_UPCALL_RING_PROD_HEAD_OFF,
    SHM_UPCALL_RING_SLOTS_OFF,
};
use os_abi::constants::{
    DOMAIN_COMPOSITOR, DOMAIN_CONSOLE, DOMAIN_DEVMGR, DOMAIN_FIRMWARE, DOMAIN_GOV,
    DOMAIN_IDL_REGISTRY, DOMAIN_MEMORY, DOMAIN_PROCMGR, DOMAIN_RESCUE, DOMAIN_SCHED,
    DOMAIN_STORAGE, KERN_CONSOLE_SHM_DIRTY_BATCH_OFF, KERN_CONSOLE_SHM_FAST_STATUS_OFF,
    KERN_CONSOLE_SHM_IDL_REQ_OFF, KERN_CONSOLE_SHM_LIVE_TELEM_OFF,
    KERN_CONSOLE_SHM_MAX_DIRTY_RECTS, KERN_CONSOLE_SHM_PROC_TABLE_OFF,
    KERN_CONSOLE_SHM_RESCUE_DIAG_OFF, KERN_CONSOLE_SHM_UPCALL_RING_OFF,
    KERN_CONSOLE_SHM_UPCALL_SLOTS,
};
use os_abi::display_abi::BootFramebufferDesc;
use os_abi::fast_status::{KernelFastStatus, KernelFastStatusSnapshot};
use os_abi::operation_abi::DataFreshness;
use os_abi::proc_snapshot::{
    KernelProcessTableSnapshot, PROC_SNAPSHOT_MAX_ENTRIES, ProcessSnapshotEntry,
};
use os_abi::rescue_diag::{
    RESCUE_FLAG_QUARANTINED, RESCUE_FLAG_RECOVERABLE, RESCUE_FLAG_RESTARTED, RescueDiagClass,
    RescueDiagnosticRecord, RescueDiagnosticRing, RescueHintCode, RescueLayer,
};
use os_abi::upcall_abi::KernelUpcallEvent;
use os_arch_x86_64::fb_blit::{WcBlitTarget, blit_dirty_rect_wc_nofence, flush_wc_write_buffers};

use crate::ipc::portal_bridge::BridgeInitFacts;

/// Inspect Ring 2's SHM `ConsoleIpcRequest::request_flags` to determine whether the callee
/// consumes a freshly sealed 128 B `ConsoleLiveTelemetry` snapshot (zero Ring 1 op hardcoding).
#[inline]
pub fn request_needs_live_telemetry(portal_hhdm_va: u64) -> bool {
    let req_ptr = portal_hhdm_va.wrapping_add(KERN_CONSOLE_SHM_IDL_REQ_OFF as u64)
        as *const ConsoleIpcRequest;
    // SAFETY: `KERN_CONSOLE_SHM_IDL_REQ_OFF + sizeof(ConsoleIpcRequest)` lies inside the
    // validated HHDM SHM portal mapped RW+NX (`PTE_USER = 0`).
    let flags = unsafe { core::ptr::read_volatile(core::ptr::addr_of!((*req_ptr).request_flags)) };
    (flags & CONSOLE_IPC_FLAG_NEEDS_TELEMETRY) != 0
}

#[inline]
pub const fn compute_attached_domains_mask(f: &BridgeInitFacts) -> u32 {
    (1u32 << DOMAIN_CONSOLE)
        | (1u32 << DOMAIN_GOV)
        | (1u32 << DOMAIN_IDL_REGISTRY)
        | (1u32 << DOMAIN_MEMORY)
        | (1u32 << DOMAIN_SCHED)
        | (1u32 << DOMAIN_RESCUE)
        | (if f.active_procs > 0 {
            1u32 << DOMAIN_PROCMGR
        } else {
            0
        })
        | (if (f.devices_discovered | f.devices_online) > 0 {
            1u32 << DOMAIN_DEVMGR
        } else {
            0
        })
        | (if f.fw_nodes_verified > 0 {
            1u32 << DOMAIN_FIRMWARE
        } else {
            0
        })
        | (if (f.disks_online as u64 | f.pool_total_blocks) > 0 {
            1u32 << DOMAIN_STORAGE
        } else {
            0
        })
        | (if f.fb_desc.is_some() {
            1u32 << DOMAIN_COMPOSITOR
        } else {
            0
        })
}

/// Blit up to `KERN_CONSOLE_SHM_MAX_DIRTY_RECTS` rects staged at `KERN_CONSOLE_SHM_DIRTY_BATCH_OFF`
/// in ONE Ring 0 entry (zero VRAM reads, PAT-WC writes, hardware `SurfaceLease` occluder clipping).
pub fn blit_dirty_batch_from_shm(
    portal_hhdm_va: u64,
    hdr: &ConsoleShmPortalHeader,
    fb: &BootFramebufferDesc,
    caller_pid: u16,
    leases: &SurfaceLeaseTable<8>,
    requested_count: u64,
) -> u64 {
    let batch_ptr = portal_hhdm_va.wrapping_add(KERN_CONSOLE_SHM_DIRTY_BATCH_OFF as u64)
        as *mut ConsoleDirtyBatch;
    // SAFETY: `KERN_CONSOLE_SHM_DIRTY_BATCH_OFF + sizeof(ConsoleDirtyBatch)` lies inside the
    // validated 4 KiB SHM control page mapped RW+NX under supervisor HHDM (`PTE_USER = 0`).
    let (staged_count, band_y_origin) = unsafe {
        (
            core::ptr::read_volatile(core::ptr::addr_of!((*batch_ptr).count)),
            core::ptr::read_volatile(core::ptr::addr_of!((*batch_ptr).band_y_origin)),
        )
    };
    let n = (requested_count as usize)
        .min(usize::from(staged_count))
        .min(KERN_CONSOLE_SHM_MAX_DIRTY_RECTS);
    if n == 0 {
        return 0;
    }
    let src_va = portal_hhdm_va.wrapping_add(u64::from(hdr.surface_offset));
    let src_len_u32 = (hdr.surface_bytes as usize) / 4;
    // SAFETY: HHDM WB-RAM surface validated by `hdr.validate()`; PAT-WC `fb` validated at boot.
    let src_pixels = unsafe { core::slice::from_raw_parts(src_va as *const u32, src_len_u32) };
    let target = WcBlitTarget {
        dst_fb_va: fb.virt_base,
        dst_len_bytes: fb.size_bytes as usize,
        dst_stride_px: fb.stride_pixels as usize,
        width_px: fb.width as usize,
        height_px: fb.height as usize,
        band_y_origin: usize::from(band_y_origin),
    };
    let mut total_px = 0u64;
    let mut err = false;
    let mut i = 0usize;
    if let Some(lease) = leases.find_active_for_owner(caller_pid) {
        let mut strips = [os_abi::display_abi::DirtyRect::default(); 8];
        while i < n {
            // SAFETY: `i < n <= KERN_CONSOLE_SHM_MAX_DIRTY_RECTS` is in-bounds of `batch_ptr.rects`.
            let rect =
                unsafe { core::ptr::read_volatile(core::ptr::addr_of!((*batch_ptr).rects[i])) };
            let strip_n = clip_rect_against_lease(
                lease,
                fb.width as u16,
                fb.height as u16,
                rect,
                &mut strips,
            );
            for s in strips.iter().take(strip_n) {
                // SAFETY: `target` and `src_pixels` are validated disjoint WB-RAM -> PAT-WC VRAM mappings.
                match unsafe {
                    blit_dirty_rect_wc_nofence(
                        target,
                        src_pixels,
                        hdr.fb_stride_pixels as usize,
                        *s,
                    )
                } {
                    Ok(px) => total_px = total_px.saturating_add(px as u64),
                    Err(_) => {
                        err = true;
                        break;
                    }
                }
            }
            if err {
                break;
            }
            i += 1;
        }
    } else {
        while i < n {
            // SAFETY: `i < n <= KERN_CONSOLE_SHM_MAX_DIRTY_RECTS` is in-bounds of `batch_ptr.rects`.
            let rect =
                unsafe { core::ptr::read_volatile(core::ptr::addr_of!((*batch_ptr).rects[i])) };
            // SAFETY: `target` and `src_pixels` are validated disjoint WB-RAM -> PAT-WC VRAM mappings.
            match unsafe {
                blit_dirty_rect_wc_nofence(target, src_pixels, hdr.fb_stride_pixels as usize, rect)
            } {
                Ok(px) => total_px = total_px.saturating_add(px as u64),
                Err(_) => {
                    err = true;
                    break;
                }
            }
            i += 1;
        }
    }
    if !err {
        // SAFETY: Domain C2 Page 3 holds validated `ConsoleDirtyBatch` under HHDM; clear count post-blit.
        unsafe {
            core::ptr::write_volatile(core::ptr::addr_of_mut!((*batch_ptr).count), 0);
        }
    }
    if err || total_px > 0 {
        flush_wc_write_buffers();
    }
    if err { u64::MAX } else { total_px }
}

/// Returns `true` iff Ring 1's lock-free `UpcallRing` in Domain B has unconsumed events.
#[inline]
pub fn has_pending_upcalls(portal_hhdm_va: u64) -> bool {
    let base = portal_hhdm_va.wrapping_add(KERN_CONSOLE_SHM_UPCALL_RING_OFF as u64) as usize;
    // SAFETY: Domain B Page 1 (`4224..`) holds initialized SPSC `UpcallRing` atomics under HHDM.
    unsafe {
        let prod = &*((base + SHM_UPCALL_RING_PROD_HEAD_OFF) as *const AtomicU32);
        let cons = &*((base + SHM_UPCALL_RING_CONS_TAIL_OFF) as *const AtomicU32);
        prod.load(Ordering::Acquire) != cons.load(Ordering::Relaxed)
    }
}

/// Lock-free SPSC producer push into SHM `UpcallRing` at `KERN_CONSOLE_SHM_UPCALL_RING_OFF`
/// (`Acquire` on consumer tail, volatile slot write, `Release` on producer head).
#[cold]
pub fn push_shm_upcall_event(
    portal_hhdm_va: u64,
    seq: u64,
    kind: u16,
    source_domain_id: u32,
    subject_id: u32,
    detail_code: u32,
    tick: u64,
) -> bool {
    let base = portal_hhdm_va.wrapping_add(KERN_CONSOLE_SHM_UPCALL_RING_OFF as u64) as usize;
    let cap = KERN_CONSOLE_SHM_UPCALL_SLOTS as u32;
    let mask = cap - 1;
    // SAFETY: `KERN_CONSOLE_SHM_UPCALL_RING_OFF + SHM_UPCALL_RING_BYTES <= 8192` (Domain B Page 1)
    // verified at compile time inside `os_abi::console_shm`; `KernelUpcallEvent` is 8 B aligned.
    unsafe {
        let prod = &*((base + SHM_UPCALL_RING_PROD_HEAD_OFF) as *const AtomicU32);
        let cons = &*((base + SHM_UPCALL_RING_CONS_TAIL_OFF) as *const AtomicU32);
        let dropped = &*((base + SHM_UPCALL_RING_DROPPED_OFF) as *const AtomicU32);
        let head = prod.load(Ordering::Relaxed);
        let tail = cons.load(Ordering::Acquire);
        if head.wrapping_sub(tail) >= cap {
            dropped.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let sealed = KernelUpcallEvent {
            seq,
            kind,
            severity: 3,
            target_domain_id: u32::from(DOMAIN_GOV),
            source_domain_id,
            subject_id,
            detail_code,
            tick,
            ..KernelUpcallEvent::empty()
        }
        .seal();
        let slot_idx = (head & mask) as usize;
        let dst = ((base + SHM_UPCALL_RING_SLOTS_OFF) as *mut KernelUpcallEvent).add(slot_idx);
        core::ptr::write(dst, sealed);
        prod.store(head.wrapping_add(1), Ordering::Release);
        true
    }
}

#[inline(always)]
fn live_committed_pages(f: &BridgeInitFacts) -> u64 {
    f.mem_committed_pages
        .saturating_add(crate::mm::mem_domain::live_used_pages())
}

/// Dynamic counters passed by reference into [`write_live_telemetry`] (3 register args, 0 stack spills).
pub struct LiveTelemDyn {
    pub tick_seq: u64,
    pub ipc_switch_count: u64,
    pub async_completed_count: u64,
    pub snapshot_seq: u32,
    pub domain_id: u16,
    pub op_id: u32,
    pub req_seq: u32,
    pub attached_domains_mask: u32,
}

/// Seal and publish a 128-byte `ConsoleLiveTelemetry` snapshot into HHDM SHM `idl_rep_offset`.
#[inline(never)]
pub fn write_live_telemetry(f: &BridgeInitFacts, hdr: &ConsoleShmPortalHeader, d: &LiveTelemDyn) {
    let (fb_w, fb_h) = f.fb_desc.map_or((0, 0), |b| (b.width, b.height));
    let freshness = if f.dual_cpl3_active {
        DataFreshness::Live as u8
    } else {
        DataFreshness::BootSnapshot as u8
    };
    let total_committed = live_committed_pages(f);
    let telem = ConsoleLiveTelemetry {
        magic: 0,
        abi_version: 0,
        active_procs: f.active_procs,
        ticks_executed: d.tick_seq,
        runnable_rt: f.runnable_rt,
        runnable_fair: f.active_procs,
        active_timers: f.active_timers,
        async_pending: 0,
        direct_ipc_switches: d.ipc_switch_count,
        async_completed: d.async_completed_count,
        devices_discovered: f.devices_discovered,
        devices_online: f.devices_online,
        fw_nodes_verified: f.fw_nodes_verified,
        disks_online: f.disks_online,
        mem_committed_pages: total_committed,
        mem_total_pages: f.mem_total_pages,
        fb_width: fb_w,
        fb_height: fb_h,
        policy_epoch: f.policy_epoch,
        pool_used_blocks: f.pool_used_blocks,
        pool_total_blocks: f.pool_total_blocks,
        last_op_id: d.op_id,
        last_status: 0,
        theme_preset_id: hdr.theme_preset_id,
        req_seq: d.req_seq,
        response_domain_id: d.domain_id,
        freshness,
        provider_ready_flags: u8::from(f.dual_cpl3_active),
        snapshot_seq: d.snapshot_seq,
        attached_domains_mask: d.attached_domains_mask,
        reserved0: 0,
        crc32c: 0,
    }
    .seal();
    let rep_va = f
        .portal_hhdm_va
        .wrapping_add(KERN_CONSOLE_SHM_LIVE_TELEM_OFF as u64);
    // SAFETY: Domain A Page 0 (`256..384`) holds `ConsoleLiveTelemetry` under HHDM RW (`PTE_USER = 0`).
    unsafe {
        core::ptr::write(rep_va as *mut ConsoleLiveTelemetry, telem);
    }
    publish_fast_status(f, d.tick_seq, d.ipc_switch_count);
    core::sync::atomic::fence(Ordering::Release);
}

/// Publish lightweight Domain A seqlock status update without recomputing full 128 B CRC32C.
#[inline(never)]
pub fn publish_fast_status(f: &BridgeInitFacts, tick_seq: u64, ipc_switch_count: u64) {
    let total_committed = live_committed_pages(f);
    let fast_va = f
        .portal_hhdm_va
        .wrapping_add(KERN_CONSOLE_SHM_FAST_STATUS_OFF as u64);
    // SAFETY: Domain A Page 0 (`128..192`) holds initialized `KernelFastStatus` under HHDM.
    let fast = unsafe { &*(fast_va as *const KernelFastStatus) };
    fast.publish(&KernelFastStatusSnapshot {
        policy_epoch: f.policy_epoch,
        mem_committed_pages: total_committed,
        mem_total_pages: f.mem_total_pages,
        mem_free_pages: f.mem_total_pages.saturating_sub(total_committed),
        ipc_switches: ipc_switch_count,
        ticks_executed: tick_seq,
        active_procs: f.active_procs,
        active_timers: f.active_timers,
        devices_discovered: f.devices_discovered,
        devices_online: f.devices_online,
        online_cpus: f.online_cpus,
        disks_online: f.disks_online as u8,
        storage_epoch: 0,
        locale_ready: false,
    });
    let mut rows = [ProcessSnapshotEntry::EMPTY; PROC_SNAPSHOT_MAX_ENTRIES];
    let (n, active_slot, focused_slot) =
        crate::proc::context_switch::snapshot_process_table(tick_seq, &mut rows);
    if n > 0 {
        let pt_va = f
            .portal_hhdm_va
            .wrapping_add(KERN_CONSOLE_SHM_PROC_TABLE_OFF as u64);
        // SAFETY: Domain A Page 0 (`512..1088`) holds `KernelProcessTableSnapshot` under HHDM RW.
        let pt = unsafe { &*(pt_va as *const KernelProcessTableSnapshot) };
        pt.publish(active_slot, focused_slot, tick_seq, &rows[..n]);
    }
}

/// Record a CRC32C-sealed Ring 0 diagnostic into Domain A `RescueDiagnosticRing` and emit a
/// deterministic single-line `RESCUE_EVT ...` record on COM1 for AI-agent root-cause triage.
#[cold]
#[inline(never)]
pub fn publish_rescue_diagnostic(portal_hhdm_va: u64, rec: RescueDiagnosticRecord) {
    let sealed = if portal_hhdm_va != 0 {
        let diag_va = portal_hhdm_va.wrapping_add(KERN_CONSOLE_SHM_RESCUE_DIAG_OFF as u64);
        // SAFETY: Domain A Page 0 (`1088..1664`) holds `RescueDiagnosticRing` under HHDM RW.
        let ring = unsafe { &*(diag_va as *const RescueDiagnosticRing) };
        ring.push_record(rec)
    } else {
        rec.seal()
    };
    let mut line = [0u8; 224];
    let n = sealed.format_rescue_event_line(&mut line);
    crate::boot::arch_bringup::log_com1(os_abi::utf8::str_from_fixed(&line, n));
}

/// Build and emit a structured CPL3 fault diagnostic (driver crash or Ring 2 exception).
// ALLOW_REASON: bare-metal fault path passes scalar CPU exception registers directly.
#[allow(clippy::too_many_arguments)]
#[cold]
#[inline(never)]
pub fn publish_cpl3_fault_diag(
    portal_hhdm_va: u64,
    is_driver: bool,
    domain_id: u32,
    pid: u16,
    asid: u16,
    slot_idx: usize,
    vector: u64,
    err_code: u64,
    rip: u64,
) {
    let (layer, diag_class, kerr, flags, stage_id, hint) = if is_driver {
        (
            RescueLayer::Driver,
            RescueDiagClass::DriverCrash,
            os_abi::KernelErrorCode::InternalCorruption,
            RESCUE_FLAG_RECOVERABLE | RESCUE_FLAG_QUARANTINED,
            0x01,
            RescueHintCode::RestartDriverSlot,
        )
    } else {
        (
            RescueLayer::Ring2,
            RescueDiagClass::CpuFault,
            os_abi::KernelErrorCode::InvalidRequest,
            RESCUE_FLAG_RECOVERABLE | RESCUE_FLAG_RESTARTED,
            0x02,
            RescueHintCode::InspectFaultAddr,
        )
    };
    publish_rescue_diagnostic(
        portal_hhdm_va,
        RescueDiagnosticRecord {
            layer: layer as u8,
            diag_class: diag_class as u8,
            domain_id: domain_id as u16,
            pid,
            asid,
            err_code: kerr.as_u16(),
            fault_vector: vector as u8,
            flags,
            stage_id,
            detail_code: err_code as u32,
            subject_id: slot_idx as u64,
            fault_addr: rip,
            hint_code: hint as u16,
            ..RescueDiagnosticRecord::EMPTY
        },
    );
}
