//! `os-boot-uefi`: Self-hosted minimal pure-Rust UEFI PE32+ bootloader library (`#![no_std]`,
//! zero external bootloader deps).
//!
//! Responsibilities:
//! - A/B signed boot slot selection with monotonic `min_security_version` anti-rollback
//! - Pure-Rust ELF64 `PT_LOAD` segment parser enforcing strict W^X via `os_abi::validate_elf_wx_segments`
//! - `ExitBootServices` MapKey retry state machine & `KernelBootInfo` sealing

#![no_std]
#![forbid(unsafe_code)]
#![doc(hidden)]

pub use handoff_validate::chain_verify;
pub use page_table_builder::elf64;
pub mod handoff_validate;
pub mod page_table_builder;
pub use handoff_validate::slot_select;

pub use chain_verify::{BootChainInput, BootChainVerifier, VerifiedBootArtifacts};
pub use elf64::{
    Elf64ParsedImage, parse_and_validate_blkdrv_elf64, parse_and_validate_daemon_elf64,
    parse_and_validate_elf64, parse_and_validate_gpudrv_elf64, parse_and_validate_inputdrv_elf64,
    parse_and_validate_sysd_elf64, parse_and_validate_user_elf64,
};
pub use handoff_validate::{
    parse_bootmode_cfg_strict, parse_efi_memmap_raw, validate_template_segments,
};
pub use page_table_builder::{
    HUGE_PAGE_2M_BYTES, PageFrameSink, PageTableAuditSummary, PageTableBuilder,
    audit_page_tables_strict, lookup_leaf_pte,
};
pub use slot_select::{
    BOOT_DEFAULT_TRIAL_ATTEMPTS, BOOT_HEALTH_RECORD_MAGIC, BootSlotId, BootSlotMeta, BootSlotTable,
    SlotSelection, select_boot_slot,
};

/// Pure `#![no_std]` zero-unsafe bootloader self-test covering A/B anti-rollback,
/// `ExitBootServices` MapKey retry, hardware CRC32C, and RescueFrame v2 roundtrip.
#[must_use]
pub fn run_boot_loader_selftest() -> bool {
    use os_abi::boot_handoff::{UefiExitBootServicesMachine, UefiExitState};
    use os_abi::constants::KERN_UEFI_SELFTEST_TAG;
    use os_abi::rescue_port::{RescueFrame, RescueOpcode};
    use os_arch_x86_64::crc32c_gpr;

    let digest = [0x5Au8; 32];
    let slot_a = BootSlotMeta {
        slot: BootSlotId::SlotA,
        security_version: 2,
        kernel_sha256: digest,
        expected_sha256: digest,
        verified_signature: true,
        boot_attempts_left: 3,
        marked_good: true,
    };
    let slot_b = BootSlotMeta {
        slot: BootSlotId::SlotB,
        security_version: 1,
        kernel_sha256: digest,
        expected_sha256: digest,
        verified_signature: true,
        boot_attempts_left: 3,
        marked_good: true,
    };
    let rescue = BootSlotMeta {
        slot: BootSlotId::Rescue,
        security_version: 2,
        kernel_sha256: digest,
        expected_sha256: digest,
        verified_signature: true,
        boot_attempts_left: 1,
        marked_good: true,
    };
    let Ok(sel) = select_boot_slot(BootSlotId::SlotB, &slot_a, &slot_b, &rescue, 2) else {
        return false;
    };
    if sel.chosen != BootSlotId::SlotA || !sel.fell_back {
        return false;
    }
    let mut exit_sm = UefiExitBootServicesMachine::new(4);
    if exit_sm.record_memory_map(100).is_err()
        || exit_sm.try_exit_boot_services(100, 101).is_ok()
        || exit_sm.record_memory_map(101).is_err()
        || exit_sm.try_exit_boot_services(101, 101).is_err()
        || exit_sm.state() != UefiExitState::ExitedToKernel
    {
        return false;
    }
    if crc32c_gpr(b"123456789") != os_abi::constants::CRC32C_RFC3720_CHECK_VALUE {
        return false;
    }
    let Ok(frame) =
        RescueFrame::from_payload(1, RescueOpcode::InspectHealth, KERN_UEFI_SELFTEST_TAG)
    else {
        return false;
    };
    let mut wire = [0u8; 64];
    let Ok(len) = frame.encode_into(&mut wire) else {
        return false;
    };
    RescueFrame::decode_from(&wire[..len]) == Ok(frame)
}
