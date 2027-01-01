//! Bare-metal Ring 0 structured rescue diagnostic ring & COM1 `RESCUE_EVT` emission
//! (`#![cfg(target_os = "none")]`).

#![cfg(target_os = "none")]

use os_abi::constants::KERN_CONSOLE_SHM_RESCUE_DIAG_OFF;
use os_abi::gos1::GOS1_MAGIC;
use os_abi::rescue_diag::{
    RESCUE_FLAG_QUARANTINED, RESCUE_FLAG_RECOVERABLE, RESCUE_FLAG_RESTARTED, RescueDiagClass,
    RescueDiagnosticRing, RescueHintCode, RescueLayer,
};

use crate::boot::arch_bringup::{boot_gen_full, log_com1, write_uart_bytes, write_uart_port};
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

/// Emit one Castagnoli-CRC32C-framed `GOS1` binary record strictly to COM2 (`0x2F8`).
/// `meta_hi`: `kind:8 | flags:8<<8 | plen:8<<16 | origin:8<<24 | stream_gen:16<<32` (`rdi >> 8`).
#[cold]
#[inline(never)]
pub(crate) fn emit_gos1_raw(meta_hi: u64, tick_lo: u32, words: &[u64; 5]) -> u64 {
    const _: () = assert!(os_abi::gos1::GOS1_FLAG_ALL == 0x3F);
    let k = meta_hi as u8;
    let body_words = 6usize + usize::from(k != 4);
    if k.wrapping_sub(1) >= 7
        || (meta_hi & 0xFFFF_0000_0000_C000) != 0
        || ((meta_hi >> 16) as u8) != (((body_words - 2) << 3) as u8)
    {
        return u64::MAX;
    }
    let mut raw = [
        u64::from(u32::from_le_bytes(GOS1_MAGIC)) | (meta_hi << 32),
        u64::from(tick_lo)
            | (u64::from((boot_gen_full() as u16) | 1) << 32)
            | ((meta_hi & 0xFFFF_0000_0000) << 16),
        words[0],
        words[1],
        words[2],
        words[3],
        words[4],
        0,
    ];
    let body_len = body_words << 3;
    // SAFETY: `raw` is initialized 64 B little-endian stack buffer (`body_len` is 48 or 56).
    let crc = unsafe { crate::ipc::shm_io::crc32c_raw_prefix(raw.as_ptr().cast::<u8>(), body_len) };
    raw[body_words & 7] = u64::from(crc);
    // SAFETY: `body_len + 4` is 52 or 60 bytes within the 64 B `raw` buffer.
    let ok = write_uart_port(true, unsafe {
        core::slice::from_raw_parts(raw.as_ptr().cast::<u8>(), body_len + 4)
    });
    u64::from(!ok)
}

/// Pack `(sub, err, pid, slot, sev)` into one `u64` and push to Domain B `KernelDiagRing<16>`.
#[cold]
pub fn record_kernel_diag(portal_va: u64, site_hash: u32, packed_meta: u64, detail_u64: u64) {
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
        layer_cls: u16,
        err: u16,
        hint: u16,
        stage: u8,
        flags: u8,
        s_layer: &'static str,
        s_cls: &'static str,
        s_hint: &'static str,
    }
    static PROFILES: [FaultProf; 2] = [
        FaultProf {
            layer_cls: (RescueLayer::Driver as u16) | ((RescueDiagClass::DriverCrash as u16) << 8),
            err: os_abi::KernelErrorCode::InternalCorruption.as_u16(),
            hint: RescueHintCode::RestartDriverSlot as u16,
            stage: 1,
            flags: RESCUE_FLAG_RECOVERABLE | RESCUE_FLAG_QUARANTINED,
            s_layer: " layer=DR",
            s_cls: " cls=driver_crash",
            s_hint: " hint=restart_driver\n",
        },
        FaultProf {
            layer_cls: (RescueLayer::Ring2 as u16) | ((RescueDiagClass::CpuFault as u16) << 8),
            err: os_abi::KernelErrorCode::InvalidRequest.as_u16(),
            hint: RescueHintCode::InspectFaultAddr as u16,
            stage: 2,
            flags: RESCUE_FLAG_RECOVERABLE | RESCUE_FLAG_RESTARTED,
            s_layer: " layer=R2",
            s_cls: " cls=cpu_fault",
            s_hint: " hint=inspect_fault_addr\n",
        },
    ];
    let prof = &PROFILES[usize::from(!is_driver)];
    let diag_va = portal_va.wrapping_add(KERN_CONSOLE_SHM_RESCUE_DIAG_OFF as u64);
    // SAFETY: Domain A Page 0 (`1088..1664`) holds `RescueDiagnosticRing` under HHDM RW.
    let ring = unsafe { &*(diag_va as *const RescueDiagnosticRing) };
    let seq = ring.next_sequence();
    let vals: [u64; 11] = [
        u64::from(seq),
        u64::from(percpu.active_domain_id as u16),
        u64::from(percpu.active_pid),
        u64::from(percpu.active_asid),
        u64::from(prof.err),
        u64::from(prof.stage),
        u64::from(frame.vector as u8),
        slot_idx as u64,
        if frame.vector == 14 && fault_cr2 != 0 {
            fault_cr2
        } else {
            frame.rip
        },
        u64::from(frame.error_code as u32),
        u64::from(prof.flags),
    ];
    let mut words = [
        vals[0] | (u64::from(prof.layer_cls) << 32) | (vals[1] << 48),
        vals[2] | (vals[3] << 16) | (vals[4] << 32) | (vals[6] << 48) | (vals[10] << 56),
        0,
        vals[5] | (vals[9] << 32),
        vals[7],
        vals[8],
        u64::from(prof.hint),
        0,
    ];
    // SAFETY: `[u64; 8]` matches `RescueDiagnosticRecord` (`#[repr(C)]`, 64 B, `crc32c` @ 52).
    let crc = unsafe { crate::ipc::shm_io::crc32c_raw_prefix(words.as_ptr().cast::<u8>(), 52) };
    words[6] |= u64::from(crc) << 32;
    ring.commit_presealed_words(seq, prof.err, u32::from(prof.layer_cls), 0, &words);
    const KEYS_PACKED: &[u8] = b"RESCUE_EVT seq=\0 dom=\0 pid=\0 asid=\0 err=\0 stage=\0 vec=\0 subj=0x\0 addr=0x\0 detail=\0 flags=0x\0";
    // 2-bit width code per field (0->0, 1->8, 2->16): fields 7,10 = 8, field 8 = 16.
    const WIDTH_BITS: u32 = (1 << (7 * 2)) | (2 << (8 * 2)) | (1 << (10 * 2));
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
            emit_hex_list("RESCUE_PT", b" 0x", &[active_pml4, leaf]);
        }
    }
}

#[cold]
#[inline(never)]
pub fn record_security_violation(dom: u32, pid: u16, op: u32) {
    crate::ipc::portal_bridge::push_domain_upcall(
        os_abi::upcall_abi::KernelUpcallKind::SecurityViolation,
        dom,
        pid,
        op,
    );
}

/// Pin a Ring 2 client channel for Ring 1 broker handoff (extracted from `portal_bridge.rs`).
// ALLOW_REASON: bare-metal helper borrows bridge table directly without heap wrappers.
#[allow(clippy::too_many_arguments)]
#[cold]
#[inline(always)]
pub(crate) fn pin_client_channel(
    channels: &mut os_tcb::ipc::PinnedChannelTable<16>,
    principal_kind: u8,
    focus_generation: u64,
    broker_realm: os_abi::operation_abi::ProcessRealm,
    client_pid: u16,
    proc_gen: u32,
    session_id: u32,
    rights_mask: u32,
    tier_and_realm: u16,
) -> u64 {
    use os_abi::constants::{DOMAIN_CONSOLE, DOMAIN_GOV};
    use os_abi::operation_abi::ProcessRealm;
    let client_realm = if (tier_and_realm >> 8) as u8 == ProcessRealm::UserApplication as u8 {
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
        session_id: session_id.max(1),
        session_rights_mask: rights_mask,
        session_max_tier: tier_and_realm as u8,
        principal_kind,
        focus_generation,
    };
    channels
        .pin_channel(broker_realm, spec)
        .map_or(u64::MAX, u64::from)
}

/// Read and CRC32C-verify the bare-metal `ConsoleShmPortalHeader` at `portal_hhdm_va` directly into `dst`.
///
/// # Safety
/// Caller guarantees `portal_hhdm_va` points to a readable HHDM-mapped portal header.
// ALLOW_REASON: Satisfy both Clippy `# Safety` doc lint and `REV001_UNSAFE_SAFETY` adjacent `SAFETY:` check.
#[allow(clippy::unnecessary_safety_comment)]
#[cold]
// SAFETY: Caller guarantees `portal_hhdm_va` points to a readable HHDM-mapped portal header.
pub unsafe fn read_and_validate_portal_header_into(
    portal_hhdm_va: u64,
    dst: &mut os_abi::compositor_abi::ConsoleShmPortalHeader,
) -> bool {
    // SAFETY: `portal_hhdm_va` is HHDM-mapped WB-RAM with a sealed `ConsoleShmPortalHeader` (`crc32c` @ 124).
    let valid = unsafe {
        crate::ipc::shm_io::verify_magic_ver_crc(
            portal_hhdm_va as *const u8,
            os_abi::constants::ABI_CONSOLE_PORTAL_MAGIC,
            core::mem::offset_of!(os_abi::compositor_abi::ConsoleShmPortalHeader, crc32c),
        )
    };
    if !valid {
        return false;
    }
    // SAFETY: Verified 128 B `ConsoleShmPortalHeader` copied directly into `.bss` `dst` (non-overlapping, avoids `memmove`).
    unsafe {
        core::ptr::copy_nonoverlapping(
            portal_hhdm_va as *const os_abi::compositor_abi::ConsoleShmPortalHeader,
            dst,
            1,
        );
    }
    dst.input_ring_offset == os_abi::constants::KERN_CONSOLE_SHM_INPUT_RING_OFF
        && dst.input_ring_slots == os_abi::constants::KERN_CONSOLE_SHM_INPUT_SLOTS
}
