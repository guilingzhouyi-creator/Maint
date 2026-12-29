//! Bare-metal Ring 0 structured rescue diagnostic ring & COM1 `RESCUE_EVT` emission
//! (`#![cfg(target_os = "none")]`).

#![cfg(target_os = "none")]

use os_abi::constants::KERN_CONSOLE_SHM_RESCUE_DIAG_OFF;
use os_abi::rescue_diag::{
    RESCUE_FLAG_QUARANTINED, RESCUE_FLAG_RECOVERABLE, RESCUE_FLAG_RESTARTED, RescueDiagClass,
    RescueDiagnosticRing, RescueHintCode, RescueLayer,
};

use crate::boot::arch_bringup::{is_com2_ready, log_com1, set_active_uart_com2, write_uart_bytes};
pub use crate::ipc::crash_xray::{pack_r0_dag_meta, record_r0_dag};

/// Write a decimal (`hex_nibbles == 0`) or fixed-width uppercase hex `val` after `key` on active UART.
#[cold]
#[inline(never)]
pub fn write_com1_u64(key: &[u8], mut val: u64, hex_nibbles: u8) {
    write_uart_bytes(key);
    let mut digits = [0u8; 16];
    let mut n = 0usize;
    if hex_nibbles > 0 {
        let min_n = usize::from(hex_nibbles).min(16);
        while n < min_n {
            let d = (val & 0xF) as u8;
            digits[15 - (n & 15)] = if d < 10 { b'0' + d } else { b'A' + (d - 10) };
            val >>= 4;
            n += 1;
        }
    } else {
        let mut v = val as u32;
        loop {
            digits[15 - (n & 15)] = b'0' + (v % 10) as u8;
            v /= 10;
            n += 1;
            if v == 0 {
                break;
            }
        }
    }
    if let Some(s) = digits.get(16usize.saturating_sub(n)..) {
        write_uart_bytes(s);
    }
}

#[cold]
#[inline(never)]
pub(crate) fn emit_hex_list(prefix: &str, sep: &[u8], vals: &[u64]) {
    write_uart_bytes(prefix.as_bytes());
    let mut i = 0usize;
    while i < vals.len() {
        write_com1_u64(sep, vals[i], 16);
        i += 1;
    }
    write_uart_bytes(b"\n");
}

#[cold]
#[inline(never)]
pub(crate) fn emit_hex_list_pfx(prefix: &str, vals: &[u64]) {
    emit_hex_list(prefix, b" 0x", vals);
}

/// Emit a 4-word machine telemetry frame (`is_mem_ledger`: `MEM_LEDGER` vs `TELEM_EVT`/`LIFECYCLE_EVT`)
/// to dedicated COM2 (`0x2F8`) when present, and to COM1 when lifecycle or COM2 is absent.
#[cold]
#[inline(never)]
pub(crate) fn emit_telem_words(is_mem_ledger: bool, vals: &[u64; 4]) {
    let com2 = is_com2_ready();
    if com2 {
        set_active_uart_com2(true);
        emit_hex_list_pfx(
            if is_mem_ledger {
                "MEM_LEDGER"
            } else {
                "TELEM_EVT"
            },
            vals,
        );
        set_active_uart_com2(false);
    }
    if !is_mem_ledger || !com2 {
        emit_hex_list_pfx(
            if is_mem_ledger {
                "MEM_LEDGER"
            } else {
                "LIFECYCLE_EVT"
            },
            vals,
        );
    }
}

/// Pack `(sub, err, pid, slot, sev)` into one `u64` and push to Domain B `KernelDiagRing<16>`.
#[cold]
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

/// Build, commit, and emit a structured CPL3 fault diagnostic (driver crash or Ring 2 exception),
/// plus a deterministic `RESCUE_PT` X-Ray line (`cr3 pte`) on `#PF` for AI-agent triage.
#[cold]
#[inline(never)]
pub fn publish_cpl3_fault_diag(
    is_driver: bool,
    percpu: &os_arch_x86_64::cpu::PerCpuArea,
    slot_idx: usize,
    frame: &os_arch_x86_64::trap::TrapFrame,
    fault_cr2: u64,
) {
    let portal_va = crate::ipc::portal_bridge::portal_hhdm_va();
    if portal_va == 0 {
        return;
    }
    struct FaultProf {
        meta: u64, // layer | cls<<8 | stage<<16 | flags<<24 | err<<32 | hint<<48
        s_layer: &'static str,
        s_cls: &'static str,
        s_hint: &'static str,
    }
    const fn mk_prof(
        layer: RescueLayer,
        cls: RescueDiagClass,
        err: os_abi::KernelErrorCode,
        flags: u8,
        stage: u8,
        hint: RescueHintCode,
        s_layer: &'static str,
        s_cls: &'static str,
        s_hint: &'static str,
    ) -> FaultProf {
        let meta = (layer as u64)
            | ((cls as u64) << 8)
            | ((stage as u64) << 16)
            | ((flags as u64) << 24)
            | ((err.as_u16() as u64) << 32)
            | ((hint as u64) << 48);
        FaultProf {
            meta,
            s_layer,
            s_cls,
            s_hint,
        }
    }
    static PROFILES: [FaultProf; 2] = [
        mk_prof(
            RescueLayer::Driver,
            RescueDiagClass::DriverCrash,
            os_abi::KernelErrorCode::InternalCorruption,
            RESCUE_FLAG_RECOVERABLE | RESCUE_FLAG_QUARANTINED,
            1,
            RescueHintCode::RestartDriverSlot,
            " layer=DR",
            " cls=driver_crash",
            " hint=restart_driver\n",
        ),
        mk_prof(
            RescueLayer::Ring2,
            RescueDiagClass::CpuFault,
            os_abi::KernelErrorCode::InvalidRequest,
            RESCUE_FLAG_RECOVERABLE | RESCUE_FLAG_RESTARTED,
            2,
            RescueHintCode::InspectFaultAddr,
            " layer=R2",
            " cls=cpu_fault",
            " hint=inspect_fault_addr\n",
        ),
    ];
    let prof = &PROFILES[usize::from(!is_driver)];
    let m = prof.meta;
    let layer_cls = (m & 0xFFFF) as u32;
    let stage = ((m >> 16) & 0xFF) as u8;
    let flags = ((m >> 24) & 0xFF) as u8;
    let err = ((m >> 32) & 0xFFFF) as u16;
    let hint = (m >> 48) as u16;
    let (dom, pid, asid) = (
        percpu.active_domain_id as u16,
        percpu.active_pid,
        percpu.active_asid,
    );
    let (vec, detail) = (frame.vector as u8, frame.error_code as u32);
    let fault_addr = if vec == 14 && fault_cr2 != 0 {
        fault_cr2
    } else {
        frame.rip
    };
    let diag_va = portal_va.wrapping_add(KERN_CONSOLE_SHM_RESCUE_DIAG_OFF as u64);
    let seq;
    // SAFETY: Domain A Page 0 (`1088..1664`) holds `RescueDiagnosticRing` under HHDM RW;
    // `[u64; 8]` matches `RescueDiagnosticRecord` (`#[repr(C)]`, 64 B, `crc32c` @ 52).
    unsafe {
        let ring = &*(diag_va as *const RescueDiagnosticRing);
        seq = ring.next_sequence();
        let mut words = [
            u64::from(seq) | (u64::from(layer_cls) << 32) | (u64::from(dom) << 48),
            u64::from(pid)
                | (u64::from(asid) << 16)
                | (u64::from(err) << 32)
                | (u64::from(vec) << 48)
                | (u64::from(flags) << 56),
            0,
            u64::from(stage) | (u64::from(detail) << 32),
            slot_idx as u64,
            fault_addr,
            u64::from(hint),
            0,
        ];
        let crc = crate::ipc::shm_io::crc32c_raw_prefix(words.as_ptr().cast::<u8>(), 52);
        words[6] |= u64::from(crc) << 32;
        ring.commit_presealed_words(seq, err, layer_cls, 0, &words);
    }
    const KEYS_PACKED: &[u8] = b"RESCUE_EVT seq=\0 dom=\0 pid=\0 asid=\0 err=\0 stage=\0 vec=\0 subj=0x\0 addr=0x\0 detail=\0 flags=0x\0";
    // 2-bit width code per field (0->0, 1->8, 2->16): fields 7,10 = 8, field 8 = 16.
    const WIDTH_BITS: u32 = (1 << (7 * 2)) | (2 << (8 * 2)) | (1 << (10 * 2));
    let vals: [u64; 11] = [
        u64::from(seq),
        u64::from(dom),
        u64::from(pid),
        u64::from(asid),
        u64::from(err),
        u64::from(stage),
        u64::from(vec),
        u64::from(slot_idx as u32),
        fault_addr,
        u64::from(detail),
        u64::from(flags),
    ];
    let (mut p, mut off) = (0usize, 0usize);
    while p < 11 {
        if p == 1 {
            log_com1(prof.s_layer);
        } else if p == 4 {
            log_com1(prof.s_cls);
        }
        let start = off;
        while off < KEYS_PACKED.len() && KEYS_PACKED[off] != 0 {
            off += 1;
        }
        let wcode = (WIDTH_BITS >> (p * 2)) & 3;
        if let Some(k) = KEYS_PACKED.get(start..off) {
            write_com1_u64(k, vals[p], (wcode as u8) << 3);
        }
        off += 1;
        p += 1;
    }
    log_com1(prof.s_hint);
    if frame.vector == 14 {
        let hhdm = crate::mm::mem_domain::hhdm_offset();
        let active_pml4 = crate::boot::arch_bringup::read_cr3_phys();
        if hhdm != 0 && active_pml4 != 0 {
            let leaf =
                crate::ipc::crash_xray::walk_leaf_pte_hhdm(hhdm, active_pml4, fault_cr2, false);
            emit_hex_list_pfx("RESCUE_PT", &[active_pml4, leaf]);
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
    channels: &mut os_tcb::ipc::PinnedChannelTable<16>,
    anchors: &mut os_tcb::ipc::TerminalLifecycleAnchorTable<16>,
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
    // SAFETY: `hdr` is a local `#[repr(C)]` struct with `magic`, `abi_version`, and `crc32c` @ 124.
    let valid = unsafe {
        crate::ipc::shm_io::verify_magic_ver_crc(
            core::ptr::from_ref(&hdr).cast::<u8>(),
            os_abi::constants::ABI_CONSOLE_PORTAL_MAGIC,
            core::mem::offset_of!(os_abi::compositor_abi::ConsoleShmPortalHeader, crc32c),
        )
    };
    (valid && hdr.input_ring_slots.is_power_of_two()).then_some(hdr)
}
