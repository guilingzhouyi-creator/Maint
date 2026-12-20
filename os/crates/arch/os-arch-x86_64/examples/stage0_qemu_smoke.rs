//! Headless QEMU Stage 0 bare-metal smoke test for `os-arch-x86_64`.
//!
//! - When compiled for `x86_64-unknown-uefi`, executes directly under OVMF in `qemu-system-x86_64`,
//!   verifies `X86_64Arch` (`encode_fixed_ipi_icr`, `audit_root_extend`, W^X fail-closed check),
//!   writes `STAGE0_X86_64_ARCH_OK` to COM1 (`0x3F8`), and exits QEMU via `isa-debug-exit` (`0xF4`).
//! - On host builds (`not(target_os = "uefi")`), runs the same `X86_64Arch` smoke checks cleanly.

#![cfg_attr(target_os = "uefi", no_std)]
#![cfg_attr(target_os = "uefi", no_main)]

use os_abi::arch_port::{ArchPort, FrameId, PagePerms, VSpaceId};
use os_abi::constants::{KERN_PAGE_PERM_EXEC, KERN_PAGE_PERM_READ, KERN_PAGE_PERM_WRITE};
use os_abi::error::KernelErrorCode;
use os_arch_x86_64::X86_64Arch;
use os_arch_x86_64::arch::{TLB_SHOOTDOWN_IPI_VECTOR, encode_fixed_ipi_icr};
use os_arch_x86_64::cpu::CpuFeatures;

fn run_stage0_arch_checks() -> bool {
    let mut arch = X86_64Arch::new(
        0xFFFF_8000_0000_0000,
        0x1000,
        None,
        None,
        CpuFeatures::from_bits(0),
    );

    // 1. W^X page mapping MUST fail closed before dereferencing page tables.
    let wx = PagePerms(KERN_PAGE_PERM_READ | KERN_PAGE_PERM_WRITE | KERN_PAGE_PERM_EXEC);
    if arch.map_frame(VSpaceId(1), 0x2000, FrameId(0x2000_0000), 12, wx)
        != Err(KernelErrorCode::PermissionDenied)
    {
        return false;
    }

    // 2. Fixed IPI encoder accepts TLB shootdown vector and rejects exception vectors / INIT.
    if encode_fixed_ipi_icr(0, TLB_SHOOTDOWN_IPI_VECTOR).is_err()
        || encode_fixed_ipi_icr(0, 0x10).is_ok()
    {
        return false;
    }

    // 3. Option-B slow-path audit root extension updates digest & monotonic epoch counter.
    let digest = [0xA5u8; 32];
    if arch.audit_root_extend(&digest).is_err() {
        return false;
    }
    arch.last_audit_root() == digest && arch.audit_root_epochs() == 1
}

#[cfg(target_os = "uefi")]
mod uefi_entry {
    use core::arch::asm;

    #[inline]
    fn com1_write_byte(byte: u8) {
        let mut status: u8 = 0;
        for _ in 0..4096 {
            // SAFETY: x86 COM1 line status register (`0x3FD`) read in ring 0 UEFI firmware mode.
            unsafe {
                asm!("in al, dx", out("al") status, in("dx") 0x03FDu16, options(nomem, nostack));
            }
            if (status & 0x20) != 0 {
                break;
            }
        }
        // SAFETY: COM1 transmit holding register (`0x3F8`) write in ring 0 UEFI firmware mode.
        unsafe {
            asm!("out dx, al", in("dx") 0x03F8u16, in("al") byte, options(nomem, nostack));
        }
    }

    fn com1_write_str(msg: &str) {
        for &b in msg.as_bytes() {
            com1_write_byte(b);
        }
    }

    fn qemu_debug_exit(code: u32) -> ! {
        // SAFETY: QEMU `isa-debug-exit` (`iobase=0xf4,iosize=0x04`) terminates VM cleanly with `(code << 1) | 1`.
        unsafe {
            asm!("out dx, eax", in("dx") 0x00F4u16, in("eax") code, options(nomem, nostack));
        }
        loop {
            // SAFETY: Halt CPU cleanly if debug-exit device is absent.
            unsafe {
                asm!("hlt", options(nomem, nostack));
            }
        }
    }

    #[unsafe(no_mangle)]
    pub extern "efiapi" fn efi_main(
        _image_handle: *mut core::ffi::c_void,
        _system_table: *mut core::ffi::c_void,
    ) -> usize {
        if super::run_stage0_arch_checks() {
            com1_write_str("STAGE0_X86_64_ARCH_OK\r\n");
            qemu_debug_exit(0x10);
        } else {
            com1_write_str("STAGE0_X86_64_ARCH_FAIL\r\n");
            qemu_debug_exit(0x11);
        }
    }

    #[panic_handler]
    fn panic_halt(_info: &core::panic::PanicInfo<'_>) -> ! {
        com1_write_str("STAGE0_X86_64_PANIC\r\n");
        qemu_debug_exit(0x12);
    }
}

#[cfg(not(target_os = "uefi"))]
fn main() {
    assert!(run_stage0_arch_checks(), "stage0 x86_64 arch smoke failed");
}
