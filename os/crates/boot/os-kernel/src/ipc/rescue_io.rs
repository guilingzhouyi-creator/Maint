//! Bare-metal Ring 0 structured rescue diagnostic ring & COM1 `RESCUE_EVT` emission
//! (`#![cfg(target_os = "none")]`).

#![cfg(target_os = "none")]

use os_abi::constants::KERN_CONSOLE_SHM_RESCUE_DIAG_OFF;
use os_abi::rescue_diag::{
    RESCUE_FLAG_QUARANTINED, RESCUE_FLAG_RECOVERABLE, RESCUE_FLAG_RESTARTED, RescueDiagClass,
    RescueDiagnosticRecord, RescueDiagnosticRing, RescueHintCode, RescueLayer,
};

use crate::boot::arch_bringup::log_com1;

/// Write a decimal or fixed-width uppercase hex `val` after `key` on COM1.
#[cold]
#[inline(never)]
pub fn write_com1_u64(key: &str, mut val: u64, hex_nibbles: u8) {
    let uart = os_arch_x86_64::Uart16550::com1();
    uart.write_str(key);
    if hex_nibbles > 0 {
        let mut i = usize::from(hex_nibbles);
        while i > 0 {
            i -= 1;
            let nib = ((val >> (i * 4)) & 0xF) as u8;
            uart.write_byte(if nib < 10 {
                b'0' + nib
            } else {
                b'A' + (nib - 10)
            });
        }
        return;
    }
    let mut digits = [0u8; 20];
    let mut n = 0usize;
    loop {
        digits[n] = b'0' + (val % 10) as u8;
        val /= 10;
        n += 1;
        if val == 0 {
            break;
        }
    }
    while n > 0 {
        n -= 1;
        uart.write_byte(digits[n]);
    }
}

#[cold]
#[inline(never)]
fn emit_kv_str(key: &str, val: &str) {
    log_com1(key);
    log_com1(val);
}

/// Record a CRC32C-sealed Ring 0 diagnostic into Domain A `RescueDiagnosticRing` and emit a
/// deterministic single-line `RESCUE_EVT ...` record on COM1 for AI-agent root-cause triage.
#[cold]
#[inline(never)]
pub fn publish_rescue_diagnostic(portal_hhdm_va: u64, rec: RescueDiagnosticRecord) {
    if portal_hhdm_va == 0 {
        return;
    }
    let diag_va = portal_hhdm_va.wrapping_add(KERN_CONSOLE_SHM_RESCUE_DIAG_OFF as u64);
    // SAFETY: Domain A Page 0 (`1088..1664`) holds `RescueDiagnosticRing` under HHDM RW.
    let r = unsafe { &*(diag_va as *const RescueDiagnosticRing) }.push_record(rec);
    write_com1_u64("RESCUE_EVT seq=", u64::from(r.seq), 0);
    emit_kv_str(" layer=", RescueLayer::from_u8(r.layer).label());
    write_com1_u64(" dom=", u64::from(r.domain_id), 0);
    write_com1_u64(" pid=", u64::from(r.pid), 0);
    write_com1_u64(" asid=", u64::from(r.asid), 0);
    emit_kv_str(" cls=", RescueDiagClass::from_u8(r.diag_class).label());
    write_com1_u64(" err=", u64::from(r.err_code), 0);
    write_com1_u64(" stage=", u64::from(r.stage_id), 0);
    write_com1_u64(" vec=", u64::from(r.fault_vector), 0);
    write_com1_u64(" subj=0x", u64::from(r.subject_id as u32), 8);
    write_com1_u64(" addr=0x", r.fault_addr, 16);
    write_com1_u64(" detail=", u64::from(r.detail_code), 0);
    write_com1_u64(" flags=0x", u64::from(r.flags), 8);
    emit_kv_str(" hint=", RescueHintCode::from_u16(r.hint_code).label());
    log_com1("\n");
}

/// Build and emit a structured CPL3 fault diagnostic (driver crash or Ring 2 exception).
#[cold]
#[inline(never)]
pub fn publish_cpl3_fault_diag(
    portal_hhdm_va: u64,
    is_driver: bool,
    percpu: &os_arch_x86_64::cpu::PerCpuArea,
    slot_idx: usize,
    frame: &os_arch_x86_64::trap::TrapFrame,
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
            domain_id: percpu.active_domain_id as u16,
            pid: percpu.active_pid,
            asid: percpu.active_asid,
            err_code: kerr.as_u16(),
            fault_vector: frame.vector as u8,
            flags,
            stage_id,
            detail_code: frame.error_code as u32,
            subject_id: slot_idx as u64,
            fault_addr: frame.rip,
            hint_code: hint as u16,
            ..RescueDiagnosticRecord::EMPTY
        },
    );
}
