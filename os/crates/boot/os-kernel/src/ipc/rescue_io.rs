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
pub fn write_com1_u64(key: &str, mut val: u64, hex_nibbles: u8) {
    let uart = os_arch_x86_64::Uart16550::com1();
    uart.write_str(key);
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
#[inline(never)]
fn emit_kv_str(key: &str, val: &str) {
    let uart = os_arch_x86_64::Uart16550::com1();
    uart.write_str(key);
    uart.write_str(val);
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
    let record = unsafe { &*(diag_va as *const RescueDiagnosticRing) }.push_record(*rec);
    write_com1_u64("RESCUE_EVT seq=", u64::from(record.seq), 0);
    emit_kv_str(" layer=", RescueLayer::from_u8(record.layer).label());
    write_com1_u64(" dom=", u64::from(record.domain_id), 0);
    write_com1_u64(" pid=", u64::from(record.pid), 0);
    write_com1_u64(" asid=", u64::from(record.asid), 0);
    emit_kv_str(" cls=", RescueDiagClass::from_u8(record.diag_class).label());
    write_com1_u64(" err=", u64::from(record.err_code), 0);
    write_com1_u64(" stage=", u64::from(record.stage_id), 0);
    write_com1_u64(" vec=", u64::from(record.fault_vector), 0);
    write_com1_u64(" subj=0x", u64::from(record.subject_id as u32), 8);
    write_com1_u64(" addr=0x", record.fault_addr, 16);
    write_com1_u64(" detail=", u64::from(record.detail_code), 0);
    write_com1_u64(" flags=0x", u64::from(record.flags), 8);
    emit_kv_str(" hint=", RescueHintCode::from_u16(record.hint_code).label());
    log_com1("\n");
}

/// Build and emit a structured CPL3 fault diagnostic (driver crash or Ring 2 exception),
/// plus a deterministic `RESCUE_PT` X-Ray line (`cr3 pte rip`) on `#PF` for AI-agent triage.
#[cold]
#[inline(never)]
pub fn publish_cpl3_fault_diag(
    is_driver: bool,
    percpu: &os_arch_x86_64::cpu::PerCpuArea,
    slot_idx: usize,
    frame: &os_arch_x86_64::trap::TrapFrame,
    fault_cr2: u64,
) {
    let mut rec = RescueDiagnosticRecord::EMPTY;
    if is_driver {
        rec.layer = RescueLayer::Driver as u8;
        rec.diag_class = RescueDiagClass::DriverCrash as u8;
        rec.err_code = os_abi::KernelErrorCode::InternalCorruption.as_u16();
        rec.flags = RESCUE_FLAG_RECOVERABLE | RESCUE_FLAG_QUARANTINED;
        rec.stage_id = 0x01;
        rec.hint_code = RescueHintCode::RestartDriverSlot as u16;
    } else {
        rec.layer = RescueLayer::Ring2 as u8;
        rec.diag_class = RescueDiagClass::CpuFault as u8;
        rec.err_code = os_abi::KernelErrorCode::InvalidRequest.as_u16();
        rec.flags = RESCUE_FLAG_RECOVERABLE | RESCUE_FLAG_RESTARTED;
        rec.stage_id = 0x02;
        rec.hint_code = RescueHintCode::InspectFaultAddr as u16;
    }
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
            let mut table_phys = active_pml4;
            let mut shift = 39u8;
            let leaf = loop {
                if table_phys < 4096
                    || table_phys >= crate::boot::boot_discovery::HHDM_MAPPED_PHYS_LIMIT
                {
                    break 0u64;
                }
                let entry_va =
                    hhdm.wrapping_add(table_phys + (((fault_cr2 >> shift) & 0x1FF) << 3));
                // SAFETY: `table_phys` is a validated HHDM-mapped 4 KiB page-table frame.
                let entry = unsafe { core::ptr::read_volatile(entry_va as *const u64) };
                if (entry & 1) == 0 || shift == 12 || (shift < 39 && (entry & 0x80) != 0) {
                    break entry;
                }
                table_phys = entry & os_abi::constants::ABI_PAGE_FRAME_MASK_52;
                shift -= 9;
            };
            write_com1_u64("RESCUE_PT cr3=0x", active_pml4, 16);
            write_com1_u64(" pte=0x", leaf, 16);
            log_com1("\n");
        }
    }
}
