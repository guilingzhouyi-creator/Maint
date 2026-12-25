//! Bare-metal Ring 0 structured rescue diagnostic ring & COM1 `RESCUE_EVT` emission
//! (`#![cfg(target_os = "none")]`).

#![cfg(target_os = "none")]

use os_abi::constants::KERN_CONSOLE_SHM_RESCUE_DIAG_OFF;
use os_abi::rescue_diag::{
    RESCUE_FLAG_QUARANTINED, RESCUE_FLAG_RECOVERABLE, RESCUE_FLAG_RESTARTED, RescueDiagClass,
    RescueDiagnosticRecord, RescueDiagnosticRing, RescueHintCode, RescueLayer,
};

use crate::boot::arch_bringup::log_com1;

/// Write a decimal (`hex_nibbles == 0`) or fixed-width uppercase hex `val` after `key` on COM1.
#[cold]
#[inline(never)]
pub fn write_com1_u64(key: &[u8], mut val: u64, hex_nibbles: u8) {
    let uart = os_arch_x86_64::Uart16550::com1();
    for &b in key {
        uart.write_byte(b);
    }
    let mut digits = [0u8; 20];
    let mut n = 0usize;
    let base = if hex_nibbles > 0 { 16u64 } else { 10u64 };
    let min_n = usize::from(hex_nibbles).clamp(1, 16);
    while n < digits.len() && (val != 0 || n < min_n) {
        let d = (val % base) as u8;
        digits[n] = if d < 10 { b'0' + d } else { b'A' + (d - 10) };
        val /= base;
        n += 1;
    }
    while n > 0 {
        n -= 1;
        uart.write_byte(digits[n]);
    }
}

#[cold]
fn emit_kv_str(key: &str, val: &str) {
    log_com1(key);
    log_com1(val);
}

/// Record a CRC32C-sealed Ring 0 diagnostic into Domain A `RescueDiagnosticRing` and emit a
/// deterministic single-line `RESCUE_EVT ...` record on COM1 for AI-agent root-cause triage.
#[cold]
#[inline(never)]
pub fn publish_rescue_diagnostic(portal_hhdm_va: u64, rec: &RescueDiagnosticRecord) {
    if portal_hhdm_va == 0 {
        return;
    }
    let diag_va = portal_hhdm_va.wrapping_add(KERN_CONSOLE_SHM_RESCUE_DIAG_OFF as u64);
    // SAFETY: Domain A Page 0 (`1088..1664`) holds `RescueDiagnosticRing` under HHDM RW.
    let r = unsafe { &*(diag_va as *const RescueDiagnosticRing) }.push_record(*rec);
    const KEYS_PACKED: &[u8] =
        b" dom=\0 pid=\0 asid=\0 err=\0 stage=\0 vec=\0 subj=0x\0 addr=0x\0 detail=\0 flags=0x\0";
    const WIDTHS: [u8; 10] = [0, 0, 0, 0, 0, 0, 8, 16, 0, 8];
    let vals: [u64; 10] = [
        u64::from(r.domain_id),
        u64::from(r.pid),
        u64::from(r.asid),
        u64::from(r.err_code),
        u64::from(r.stage_id),
        u64::from(r.fault_vector),
        u64::from(r.subject_id as u32),
        r.fault_addr,
        u64::from(r.detail_code),
        u64::from(r.flags),
    ];
    write_com1_u64(b"RESCUE_EVT seq=", u64::from(r.seq), 0);
    emit_kv_str(" layer=", RescueLayer::from_u8(r.layer).label());
    let (mut p, mut off) = (0usize, 0usize);
    while p < 10 && off < KEYS_PACKED.len() {
        let mut end = off;
        while end < KEYS_PACKED.len() && KEYS_PACKED[end] != 0 {
            end += 1;
        }
        if p == 3 {
            emit_kv_str(" cls=", RescueDiagClass::from_u8(r.diag_class).label());
        }
        write_com1_u64(&KEYS_PACKED[off..end], vals[p], WIDTHS[p]);
        off = end + 1;
        p += 1;
    }
    emit_kv_str(" hint=", RescueHintCode::from_u16(r.hint_code).label());
    log_com1("\n");
}

/// Pack `(sub, err, pid, slot, sev)` into one `u64` and push to Domain B `KernelDiagRing<16>`.
#[cold]
#[inline(never)]
pub fn record_kernel_diag(site_hash: u32, packed_meta: u64, detail_u64: u64) {
    let portal_va = crate::ipc::portal_bridge::portal_hhdm_va();
    if portal_va == 0 {
        return;
    }
    let base = portal_va.wrapping_add(os_abi::constants::KERN_CONSOLE_SHM_DIAG_RING_OFF as u64);
    // SAFETY: Domain B Page 1 (`7552..8128`, R2 UNMAPPED) holds `KernelDiagRing<16>` under HHDM.
    unsafe {
        use core::sync::atomic::{AtomicU32, Ordering};
        let hdr = base as *const AtomicU32;
        let head = (*hdr).load(Ordering::Relaxed);
        if head.wrapping_sub((*hdr.add(1)).load(Ordering::Acquire)) >= 16 {
            (*hdr.add(2)).fetch_add(1, Ordering::Relaxed);
            return;
        }
        let w2 =
            u64::from(site_hash) | (((packed_meta >> 16) & 0xFFFF) << 32) | (packed_meta << 48);
        core::ptr::write(
            ((base + 64) as *mut [u64; 4]).add((head & 15) as usize),
            [0, detail_u64, w2, packed_meta >> 32],
        );
        (*hdr).store(head.wrapping_add(1), Ordering::Release);
    }
}

#[inline(always)]
pub const fn pack_r0_diag(sub: u16, err: u16, pid: u16, slot: u8, sev: u8) -> u64 {
    (sub as u64)
        | ((err as u64) << 16)
        | ((pid as u64) << 32)
        | ((slot as u64) << 48)
        | ((sev as u64) << 56)
}

/// Build and emit a structured CPL3 fault diagnostic (driver crash or Ring 2 exception),
/// plus a deterministic `RESCUE_PT` X-Ray line (`cr3 pte rip`) on `#PF` for AI-agent triage.
#[cold]
pub fn publish_cpl3_fault_diag(
    is_driver: bool,
    percpu: &os_arch_x86_64::cpu::PerCpuArea,
    slot_idx: usize,
    frame: &os_arch_x86_64::trap::TrapFrame,
    fault_cr2: u64,
) {
    const FAULT_PROFILES: [(u8, u8, u16, u8, u32, u16); 2] = [
        (
            RescueLayer::Ring2 as u8,
            RescueDiagClass::CpuFault as u8,
            os_abi::KernelErrorCode::InvalidRequest.as_u16(),
            RESCUE_FLAG_RECOVERABLE | RESCUE_FLAG_RESTARTED,
            0x02,
            RescueHintCode::InspectFaultAddr as u16,
        ),
        (
            RescueLayer::Driver as u8,
            RescueDiagClass::DriverCrash as u8,
            os_abi::KernelErrorCode::InternalCorruption.as_u16(),
            RESCUE_FLAG_RECOVERABLE | RESCUE_FLAG_QUARANTINED,
            0x01,
            RescueHintCode::RestartDriverSlot as u16,
        ),
    ];
    let (layer, cls, err, flags, stage, hint) = FAULT_PROFILES[usize::from(is_driver)];
    let mut rec = RescueDiagnosticRecord::EMPTY;
    (
        rec.layer,
        rec.diag_class,
        rec.err_code,
        rec.flags,
        rec.stage_id,
        rec.hint_code,
    ) = (layer, cls, err, flags, stage, hint);
    rec.domain_id = percpu.active_domain_id as u16;
    rec.pid = percpu.active_pid;
    rec.asid = percpu.active_asid;
    rec.fault_vector = frame.vector as u8;
    rec.detail_code = frame.error_code as u32;
    rec.subject_id = slot_idx as u64;
    rec.fault_addr = if frame.vector == 14 && fault_cr2 != 0 {
        fault_cr2
    } else {
        frame.rip
    };
    publish_rescue_diagnostic(crate::ipc::portal_bridge::portal_hhdm_va(), &rec);
    if frame.vector == 14 {
        let hhdm = crate::mm::mem_domain::hhdm_offset();
        let active_pml4 = crate::boot::arch_bringup::read_cr3_phys();
        if hhdm != 0 && active_pml4 != 0 {
            let leaf = os_arch_x86_64::paging::lookup_leaf_pte_hhdm(hhdm, active_pml4, fault_cr2);
            write_com1_u64(b"RESCUE_PT cr3=0x", active_pml4, 16);
            write_com1_u64(b" pte=0x", leaf, 16);
            log_com1("\n");
        }
    }
}

#[inline(always)]
pub fn record_driver_fault(dom: u32, pid: u16, vec: u32) {
    crate::ipc::portal_bridge::push_domain_upcall(
        os_abi::upcall_abi::KernelUpcallKind::DomainFault,
        dom,
        pid,
        vec,
    );
}

#[inline(always)]
pub fn record_proc_exited(dom: u32, pid: u16, reason: u32) {
    crate::ipc::portal_bridge::push_domain_upcall(
        os_abi::upcall_abi::KernelUpcallKind::ProcExited,
        dom,
        pid,
        reason,
    );
}

#[inline(always)]
pub fn record_security_violation(dom: u32, pid: u16, op: u32) {
    crate::ipc::portal_bridge::push_domain_upcall(
        os_abi::upcall_abi::KernelUpcallKind::SecurityViolation,
        dom,
        pid,
        op,
    );
}

/// Pin a Ring 2 client channel & register its lifecycle anchor (extracted from `portal_bridge.rs`).
// ALLOW_REASON: bare-metal helper borrows bridge tables directly without heap wrappers.
#[allow(clippy::too_many_arguments)]
#[cold]
#[inline(always)]
pub(crate) fn pin_client_channel_and_anchor(
    channels: &mut os_tcb::ipc::PinnedChannelTable<4>,
    anchors: &mut os_tcb::ipc::TerminalLifecycleAnchorTable<4>,
    hdr: &os_abi::compositor_abi::ConsoleShmPortalHeader,
    focus_generation: u64,
    broker_realm: os_abi::operation_abi::ProcessRealm,
    client_pid: u16,
    proc_gen: u32,
    session_id: u32,
    rights_mask: u32,
    tier_and_realm: u16,
) -> u64 {
    use os_abi::constants::{DOMAIN_CONSOLE, DOMAIN_GOV};
    use os_abi::operation_abi::{ProcessRealm, TerminalLifecycleAnchor};
    let sid = session_id.max(1);
    let max_tier = (tier_and_realm & 0xFF) as u8;
    let realm_raw = (tier_and_realm >> 8) as u8;
    let client_realm = if realm_raw == ProcessRealm::UserApplication as u8 {
        ProcessRealm::UserApplication
    } else {
        ProcessRealm::UserSession
    };
    let spec = os_tcb::ipc::ChannelPinSpec {
        client_pid,
        client_proc_gen: proc_gen,
        client_domain_id: DOMAIN_CONSOLE,
        client_realm,
        service_domain_id: DOMAIN_GOV,
        session_id: sid,
        session_rights_mask: rights_mask,
        session_max_tier: max_tier,
        principal_kind: hdr.principal_kind,
        focus_generation,
    };
    let Ok(cid) = channels.pin_channel(broker_realm, spec) else {
        return u64::MAX;
    };
    let anchor = TerminalLifecycleAnchor {
        pid: client_pid,
        domain_id: DOMAIN_CONSOLE,
        job_slot: 0,
        active: 1,
        realm: client_realm as u8,
        proc_gen,
        session_id: sid,
        surface_cap_slot: hdr.surface_cap_slot,
        input_cap_slot: hdr.input_cap_slot,
        bus_channel_id: cid,
        stream_id: 1,
    };
    if anchors.register_anchor(broker_realm, anchor).is_err() {
        let _ = channels.revoke_by_process(client_pid, proc_gen);
        return u64::MAX;
    }
    u64::from(cid)
}

/// Read and CRC32C-verify the bare-metal `ConsoleShmPortalHeader` at `portal_hhdm_va`.
///
/// # Safety
/// Caller guarantees `portal_hhdm_va` points to a readable HHDM-mapped portal header.
// ALLOW_REASON: Satisfy both Clippy `# Safety` doc lint and `REV001_UNSAFE_SAFETY` adjacent `SAFETY:` check.
#[allow(clippy::unnecessary_safety_comment)]
#[cold]
// SAFETY: Caller guarantees `portal_hhdm_va` points to a readable HHDM-mapped portal header.
pub unsafe fn read_and_validate_portal_header(
    portal_hhdm_va: u64,
) -> Option<os_abi::compositor_abi::ConsoleShmPortalHeader> {
    // SAFETY: `portal_hhdm_va` is HHDM-mapped WB-RAM with a sealed `ConsoleShmPortalHeader` (`crc32c` @ 124).
    let hdr = unsafe { *(portal_hhdm_va as *const os_abi::compositor_abi::ConsoleShmPortalHeader) };
    // SAFETY: `hdr` is a local stack value whose prefix up to `crc32c` is initialized.
    let hdr_crc = unsafe {
        crate::ipc::shm_io::crc32c_raw_prefix(
            core::ptr::from_ref(&hdr).cast::<u8>(),
            core::mem::offset_of!(os_abi::compositor_abi::ConsoleShmPortalHeader, crc32c),
        )
    };
    if hdr.magic != os_abi::constants::ABI_CONSOLE_PORTAL_MAGIC
        || hdr.abi_version != os_abi::constants::ABI_VERSION
        || !hdr.input_ring_slots.is_power_of_two()
        || hdr_crc != hdr.crc32c
    {
        return None;
    }
    Some(hdr)
}
