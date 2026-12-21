//! 256-entry x86_64 64-bit Interrupt Descriptor Table (`IdtTable256`) with IST binding
//! and structured hardware exception -> `KernelErrorCode` / `FaultFrameV2` mapping.

use os_abi::error::KernelErrorCode;
use os_abi::ipc::FaultFrameV2;

use super::gdt_tss::{IST_DOUBLE_FAULT, IST_MACHINE_CHECK, IST_NMI, KERNEL_CS_SEL};

pub const VEC_DIVIDE_ERROR: u8 = 0;
pub const VEC_NMI: u8 = 2;
pub const VEC_INVALID_OPCODE: u8 = 6;
pub const VEC_DEVICE_NOT_AVAILABLE: u8 = 7;
pub const VEC_DOUBLE_FAULT: u8 = 8;
pub const VEC_GENERAL_PROTECTION: u8 = 13;
pub const VEC_PAGE_FAULT: u8 = 14;
pub const VEC_MACHINE_CHECK: u8 = 18;
pub const VEC_TLB_SHOOTDOWN_IPI: u8 = 0xFE;

/// Architectural 16-byte x86_64 64-bit IDT interrupt/trap gate descriptor.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct IdtEntry64 {
    pub offset_low: u16,
    pub selector: u16,
    pub ist: u8,
    pub type_attr: u8,
    pub offset_mid: u16,
    pub offset_high: u32,
    pub reserved: u32,
}

const _: () = {
    assert!(core::mem::size_of::<IdtEntry64>() == 16);
};

impl IdtEntry64 {
    #[must_use]
    pub const fn absent() -> Self {
        Self {
            offset_low: 0,
            selector: 0,
            ist: 0,
            type_attr: 0,
            offset_mid: 0,
            offset_high: 0,
            reserved: 0,
        }
    }

    /// Encode an interrupt gate (`0x8E`, clears IF on entry) with optional 1..=7 IST stack index.
    pub const fn interrupt_gate(handler_addr: u64, ist_index: u8) -> Result<Self, KernelErrorCode> {
        if handler_addr == 0 || ist_index > 7 {
            return Err(KernelErrorCode::InvalidField);
        }
        Ok(Self {
            offset_low: (handler_addr & 0xFFFF) as u16,
            selector: KERNEL_CS_SEL,
            ist: ist_index & 0x07,
            type_attr: 0x8E,
            offset_mid: ((handler_addr >> 16) & 0xFFFF) as u16,
            offset_high: ((handler_addr >> 32) & 0xFFFF_FFFF) as u32,
            reserved: 0,
        })
    }

    #[must_use]
    pub const fn handler_addr(&self) -> u64 {
        (self.offset_low as u64)
            | ((self.offset_mid as u64) << 16)
            | ((self.offset_high as u64) << 32)
    }

    #[must_use]
    pub const fn is_present(&self) -> bool {
        (self.type_attr & 0x80) != 0
    }
}

/// Complete 4 KiB-aligned 256-entry x86_64 IDT.
#[repr(C, align(16))]
#[derive(Debug, Clone)]
pub struct IdtTable256 {
    entries: [IdtEntry64; 256],
}

#[cfg(target_os = "none")]
#[repr(C, packed(2))]
struct IdtPointer {
    limit: u16,
    base: u64,
}

impl Default for IdtTable256 {
    fn default() -> Self {
        Self::new()
    }
}

impl IdtTable256 {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            entries: [IdtEntry64::absent(); 256],
        }
    }

    /// Bind an interrupt handler for `vector`, enforcing dedicated IST stacks on `#DF/#NMI/#MC`.
    #[cold]
    pub fn set_handler(&mut self, vector: u8, handler_addr: u64) -> Result<(), KernelErrorCode> {
        let ist = match vector {
            VEC_DOUBLE_FAULT => IST_DOUBLE_FAULT,
            VEC_NMI => IST_NMI,
            VEC_MACHINE_CHECK => IST_MACHINE_CHECK,
            _ => 0,
        };
        self.entries[usize::from(vector)] = IdtEntry64::interrupt_gate(handler_addr, ist)?;
        Ok(())
    }

    #[must_use]
    pub const fn entry(&self, vector: u8) -> &IdtEntry64 {
        &self.entries[vector as usize]
    }

    /// Load this IDT via `lidt` on bare-metal x86_64 CPL0.
    ///
    /// # Safety
    /// Caller must ensure `self` is `'static` and every present gate points to a valid
    /// `extern "x86-interrupt"` or assembly ISR entry point.
    #[cfg(target_os = "none")]
    #[cold]
    pub unsafe fn load(&'static self) {
        let ptr = IdtPointer {
            limit: (core::mem::size_of::<Self>() - 1) as u16,
            base: core::ptr::from_ref(self) as u64,
        };
        // SAFETY: `ptr` references a `'static` 16-byte aligned 256-entry IDT at CPL0.
        unsafe {
            core::arch::asm!("lidt [{}]", in(reg) &ptr, options(readonly, nostack, preserves_flags));
        }
    }
}

/// Map x86_64 CPU exception vector to canonical arch-neutral `KernelErrorCode`.
#[must_use]
pub const fn fault_vector_to_error_code(vector: u8) -> KernelErrorCode {
    match vector {
        VEC_PAGE_FAULT | VEC_GENERAL_PROTECTION => KernelErrorCode::PermissionDenied,
        VEC_INVALID_OPCODE | VEC_DIVIDE_ERROR => KernelErrorCode::InvalidRequest,
        VEC_DOUBLE_FAULT | VEC_MACHINE_CHECK => KernelErrorCode::InternalCorruption,
        _ => KernelErrorCode::Unsupported,
    }
}

/// Build an ABI-sealed `FaultFrameV2` from a trapped CPL3 CPU exception for Ring 1 supervisor
/// delivery (hashes raw address/IP/error into `addr_or_detail_hash`, never exposing raw phys addrs).
#[must_use]
pub fn build_fault_frame(
    faulting_badge: u64,
    faulting_tcb_id: u32,
    policy_epoch: u64,
    vector: u8,
    fault_addr: u64,
    fault_ip: u64,
    error_bits: u64,
) -> FaultFrameV2 {
    let mut raw_detail = [0u8; 24];
    raw_detail[0..8].copy_from_slice(&fault_addr.to_le_bytes());
    raw_detail[8..16].copy_from_slice(&fault_ip.to_le_bytes());
    raw_detail[16..24].copy_from_slice(&error_bits.to_le_bytes());
    let summary =
        os_abi::audit::fast_summary16(os_abi::constants::ABI_DOM_FAULT_DETAIL, &raw_detail);
    let addr_or_detail_hash = u64::from_le_bytes([
        summary[0], summary[1], summary[2], summary[3], summary[4], summary[5], summary[6],
        summary[7],
    ]);
    let mut frame = FaultFrameV2 {
        magic: os_abi::constants::ABI_FAULT_MAGIC,
        abi_version: os_abi::constants::ABI_VERSION,
        fault_code: u16::from(vector).max(1),
        faulting_tcb_id,
        reserved0: 0,
        flags: 0,
        faulting_badge,
        addr_or_detail_hash,
        policy_epoch,
        reserved1: [0u8; 20],
        crc32c: 0,
    };
    let wire = frame.to_le_bytes();
    frame.crc32c = os_abi::codec::crc32c_abi(&wire[..60]);
    frame
}
