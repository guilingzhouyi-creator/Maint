//! End-to-end measured boot chain verifier (`BootChainVerifier`, zero unsafe, `#![no_std]`).
//!
//! Combines A/B anti-rollback slot selection, live SHA-256 measurement of `KERNEL.ELF`,
//! strict ELF64 W^X validation, normalized memory map verification, and CRC32C sealing of
//! `FirmwareAttest` and `KernelBootInfo`.

use os_abi::boot::{BootRingTable, MemoryMapEntry};
use os_abi::boot_handoff::normalize_memory_map;
use os_abi::boot_info::{FirmwareAttest, KernelBootInfo};
use os_abi::constants::{
    ABI_BOOT_MAGIC, ABI_FW_ATTEST_MAGIC, ABI_PAGE_SHIFT_4K, ABI_VERSION, KERN_ARCH_X86_64,
    KERN_BOOT_FLAG_STRICT_ABI, KERN_BOOT_FLAG_ZERO_PTY,
};
use os_abi::crypto::{ct_eq, is_entropy_healthy, sha256};
use os_abi::error::KernelErrorCode;

use crate::elf64::{Elf64ParsedImage, parse_and_validate_elf64};
use crate::slot_select::{BootSlotId, BootSlotMeta, SlotSelection, select_boot_slot};

/// Input bundle passed to [`BootChainVerifier::verify_and_seal`].
#[derive(Debug, Clone, Copy)]
pub struct BootChainInput<'a> {
    pub preferred_slot: BootSlotId,
    pub slot_a: BootSlotMeta,
    pub slot_b: BootSlotMeta,
    pub rescue: BootSlotMeta,
    pub min_security_version: u32,
    pub kernel_elf_bytes: &'a [u8],
    pub expected_kernel_sha256: Option<[u8; 32]>,
    pub raw_memmap: &'a [MemoryMapEntry],
    pub hhdm_offset: u64,
    pub boot_epoch_secs: u64,
    pub entropy_seed: [u8; 32],
    pub boot_policy_sha256: [u8; 32],
    pub mem_map_phys_addr: u64,
    pub boot_ring_table_phys: u64,
    pub root_cnode_phys: u64,
    pub acpi_or_dtb_phys: u64,
    pub firmware_attest_phys: u64,
    pub hw_topology_phys: u64,
    pub kernel_cmd_ring_phys: u64,
}

/// Verified & CRC32C-sealed artifacts ready for `ExitBootServices` + higher-half kernel jump.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedBootArtifacts {
    pub slot_selection: SlotSelection,
    pub kernel_sha256: [u8; 32],
    pub elf: Elf64ParsedImage,
    pub normalized_memmap_count: usize,
    pub attest: FirmwareAttest,
    pub boot_info: KernelBootInfo,
}

/// Stateless measured-boot chain verifier.
pub struct BootChainVerifier;

impl BootChainVerifier {
    /// Execute full measured boot verification and emit sealed `FirmwareAttest` & `KernelBootInfo`.
    pub fn verify_and_seal(
        input: &BootChainInput<'_>,
        normalized_memmap_out: &mut [MemoryMapEntry],
    ) -> Result<VerifiedBootArtifacts, KernelErrorCode> {
        if !is_entropy_healthy(&input.entropy_seed) {
            return Err(KernelErrorCode::EntropyUnavailable);
        }
        let slot_selection = select_boot_slot(
            input.preferred_slot,
            &input.slot_a,
            &input.slot_b,
            &input.rescue,
            input.min_security_version,
        )?;
        let kernel_sha256 = sha256(input.kernel_elf_bytes);
        if let Some(expected) = input.expected_kernel_sha256
            && !ct_eq(&kernel_sha256, &expected)
        {
            return Err(KernelErrorCode::InvalidCrc);
        }
        let elf = parse_and_validate_elf64(input.kernel_elf_bytes)?;
        let normalized_memmap_count =
            normalize_memory_map(input.raw_memmap, normalized_memmap_out)?;
        if normalized_memmap_count == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        // Derive deterministic PCR root digest chaining kernel digest and boot policy digest.
        let mut pcr_input = [0u8; 64];
        pcr_input[..32].copy_from_slice(&kernel_sha256);
        pcr_input[32..64].copy_from_slice(&input.boot_policy_sha256);
        let tpm2_pcr_root = sha256(&pcr_input);

        let attest = FirmwareAttest {
            magic: ABI_FW_ATTEST_MAGIC,
            abi_version: ABI_VERSION,
            flags: 1,
            kernel_image_sha256: kernel_sha256,
            tpm2_pcr_root,
            boot_policy_sha256: input.boot_policy_sha256,
            reserved0: 0,
            attested_tick: input.boot_epoch_secs,
            crc32c: 0,
            reserved1: 0,
        }
        .seal_const();
        attest.validate()?;

        let boot_info = KernelBootInfo {
            magic: ABI_BOOT_MAGIC,
            abi_version: ABI_VERSION,
            arch_id: KERN_ARCH_X86_64,
            page_shift: ABI_PAGE_SHIFT_4K,
            hw_caps_flags: 0,
            reserved0: 0,
            mem_map_entries: normalized_memmap_count as u32,
            mem_map_phys_addr: input.mem_map_phys_addr,
            boot_ring_table_phys: input.boot_ring_table_phys,
            root_cnode_phys: input.root_cnode_phys,
            hhdm_offset: input.hhdm_offset,
            acpi_or_dtb_phys: input.acpi_or_dtb_phys,
            boot_epoch_secs: input.boot_epoch_secs,
            boot_flags: KERN_BOOT_FLAG_ZERO_PTY | KERN_BOOT_FLAG_STRICT_ABI,
            firmware_attest_phys: input.firmware_attest_phys,
            hw_topology_phys: input.hw_topology_phys,
            root_cnode_slot_count: 64,
            root_cnode_radix_bits: 6,
            root_cnode_guard_bits: 0,
            boot_ring_count: 1,
            entropy_seed: input.entropy_seed,
            mem_map_entry_size: core::mem::size_of::<MemoryMapEntry>() as u16,
            boot_ring_entry_size: core::mem::size_of::<BootRingTable>() as u16,
            reserved1: 0,
            kernel_cmd_ring_phys: input.kernel_cmd_ring_phys,
            kernel_cmd_ring_len: 64,
            reserved2: 0,
            framebuffer_desc_phys: 0,
            init_bundle_phys: 0,
            init_bundle_len: 0,
            reserved3_tail: [0; 12],
            header_crc32c: 0,
            reserved4: 0,
        }
        .seal_const();
        boot_info.validate()?;

        Ok(VerifiedBootArtifacts {
            slot_selection,
            kernel_sha256,
            elf,
            normalized_memmap_count,
            attest,
            boot_info,
        })
    }
}
