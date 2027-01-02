//! Firmware attestation, hardware topology, and strict KernelBootInfo descriptors.

//! # Kernel Boot Information & Firmware Attestation Handoff Contract
//!
//! Defines the immutable `KernelBootInfo`, `HwTopologyDesc`, and `FirmwareAttest`
//! structures transferred from `BOOTX64.EFI` to Ring 0 `os-kernel` across
//! `ExitBootServices`:
//!
//! - **Layout & Alignment Lock**: Every field offset is `#[repr(C)]`-frozen and
//!   cross-checked by `os-boot-uefi` handoff validation tests.
//! - **Measured Handoff**: Carries boot flags, framebuffer geometry, RSDP/MADT/DMAR
//!   pointers, RTC UTC validity, and SHA-256 kernel/initrd measurements.
//! - **Consolidated Capability Object Descriptors**: Co-locates static capability
//!   slot descriptor definitions (`cap_obj`) with the boot capability handoff.

use crate::boot::{BootRingTable, MemoryMapEntry};
use crate::codec::{
    Crc32cHasher, crc32c_abi, crc32c_const, is_all_zero, read_u16_le, read_u32_le, read_u64_le,
    write_bytes,
};
use crate::constants::{
    ABI_BOOT_MAGIC, ABI_FW_ATTEST_MAGIC, ABI_PAGE_BYTES_U64, ABI_PAGE_SHIFT_1G, ABI_PAGE_SHIFT_2M,
    ABI_PAGE_SHIFT_4K, ABI_PAGE_SHIFT_64K, ABI_VERSION, KERN_ARCH_AARCH64, KERN_ARCH_RISCV64,
    KERN_ARCH_X86_64, KERN_BOOT_FLAG_ALL, KERN_BOOT_FLAG_HAS_EXT_CATALOG,
    KERN_BOOT_FLAG_STRICT_ABI, KERN_BOOT_FLAG_ZERO_PTY, KERN_FW_ATTEST_FLAG_ALL, KERN_HW_CAP_ALL,
};
use crate::error::KernelErrorCode;
pub use crate::topology::HwTopologyDesc;
/// 128 B firmware root-of-trust attestation descriptor.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FirmwareAttest {
    pub magic: u32,
    pub abi_version: u16,
    pub flags: u16,
    pub kernel_image_sha256: [u8; 32],
    pub tpm2_pcr_root: [u8; 32],
    pub boot_policy_sha256: [u8; 32],
    pub reserved0: u64,
    pub attested_tick: u64,
    pub crc32c: u32,
    pub reserved1: u32,
}

const _: () = {
    assert!(core::mem::size_of::<FirmwareAttest>() == 128);
    assert!(core::mem::align_of::<FirmwareAttest>() == 8);
    assert!(core::mem::offset_of!(FirmwareAttest, crc32c) == 120);
};

impl FirmwareAttest {
    #[must_use]
    const fn encode_body_const(&self) -> [u8; 120] {
        let mut body = [0u8; 120];
        let _ = write_bytes(&mut body, 0, &self.magic.to_le_bytes());
        let _ = write_bytes(&mut body, 4, &self.abi_version.to_le_bytes());
        let _ = write_bytes(&mut body, 6, &self.flags.to_le_bytes());
        let _ = write_bytes(&mut body, 8, &self.kernel_image_sha256);
        let _ = write_bytes(&mut body, 40, &self.tpm2_pcr_root);
        let _ = write_bytes(&mut body, 72, &self.boot_policy_sha256);
        let _ = write_bytes(&mut body, 104, &self.reserved0.to_le_bytes());
        let _ = write_bytes(&mut body, 112, &self.attested_tick.to_le_bytes());
        body
    }

    #[must_use]
    pub const fn to_le_bytes_const(&self) -> [u8; 128] {
        let body = self.encode_body_const();
        let crc = crc32c_const(&body);
        let mut out = [0u8; 128];
        let _ = write_bytes(&mut out, 0, &body);
        let _ = write_bytes(&mut out, 120, &crc.to_le_bytes());
        let _ = write_bytes(&mut out, 124, &self.reserved1.to_le_bytes());
        out
    }

    #[must_use]
    pub const fn seal_const(mut self) -> Self {
        let body = self.encode_body_const();
        self.crc32c = crc32c_const(&body);
        self
    }

    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; 128] {
        let body = self.encode_body_const();
        let crc = crc32c_abi(&body);
        let mut out = [0u8; 128];
        let _ = write_bytes(&mut out, 0, &body);
        let _ = write_bytes(&mut out, 120, &crc.to_le_bytes());
        let _ = write_bytes(&mut out, 124, &self.reserved1.to_le_bytes());
        out
    }

    #[must_use]
    pub fn from_le_bytes(buf: &[u8; 128]) -> Self {
        let mut kernel_image_sha256 = [0u8; 32];
        let mut tpm2_pcr_root = [0u8; 32];
        let mut boot_policy_sha256 = [0u8; 32];
        let _ = write_bytes(&mut kernel_image_sha256, 0, &buf[8..40]);
        let _ = write_bytes(&mut tpm2_pcr_root, 0, &buf[40..72]);
        let _ = write_bytes(&mut boot_policy_sha256, 0, &buf[72..104]);
        Self {
            magic: read_u32_le(buf, 0),
            abi_version: read_u16_le(buf, 4),
            flags: read_u16_le(buf, 6),
            kernel_image_sha256,
            tpm2_pcr_root,
            boot_policy_sha256,
            reserved0: read_u64_le(buf, 104),
            attested_tick: read_u64_le(buf, 112),
            crc32c: read_u32_le(buf, 120),
            reserved1: read_u32_le(buf, 124),
        }
    }

    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != ABI_FW_ATTEST_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if (u32::from(self.flags) & !KERN_FW_ATTEST_FLAG_ALL) != 0 {
            return Err(KernelErrorCode::UnknownFlag);
        }
        if is_all_zero(&self.kernel_image_sha256)
            || is_all_zero(&self.tpm2_pcr_root)
            || is_all_zero(&self.boot_policy_sha256)
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.reserved0 != 0 || self.reserved1 != 0 {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        let body = self.encode_body_const();
        if crc32c_abi(&body) != self.crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }
}

/// 192 B strict boot info v2 (no silent fallback; zero entropy/PCR rejected).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KernelBootInfo {
    pub magic: u32,
    pub abi_version: u16,
    pub arch_id: u16,
    pub page_shift: u8,
    pub hw_caps_flags: u8,
    pub reserved0: u16,
    pub mem_map_entries: u32,
    pub mem_map_phys_addr: u64,
    pub boot_ring_table_phys: u64,
    pub root_cnode_phys: u64,
    pub hhdm_offset: u64,
    pub acpi_or_dtb_phys: u64,
    pub boot_epoch_secs: u64,
    pub boot_flags: u64,
    pub firmware_attest_phys: u64,
    pub hw_topology_phys: u64,
    pub root_cnode_slot_count: u32,
    pub root_cnode_radix_bits: u8,
    pub root_cnode_guard_bits: u8,
    pub boot_ring_count: u16,
    pub entropy_seed: [u8; 32],
    pub mem_map_entry_size: u16,
    pub boot_ring_entry_size: u16,
    pub reserved1: u32,
    pub kernel_cmd_ring_phys: u64,
    pub kernel_cmd_ring_len: u32,
    pub reserved2: u32,
    pub framebuffer_desc_phys: u64,
    pub init_bundle_phys: u64,
    pub init_bundle_len: u32,
    pub reserved3_tail: [u8; 12],
    pub header_crc32c: u32,
    pub reserved4: u32,
}

const _: () = {
    assert!(core::mem::size_of::<KernelBootInfo>() == 192);
    assert!(core::mem::align_of::<KernelBootInfo>() == 8);
    assert!(core::mem::offset_of!(KernelBootInfo, entropy_seed) == 96);
    assert!(core::mem::offset_of!(KernelBootInfo, framebuffer_desc_phys) == 152);
    assert!(core::mem::offset_of!(KernelBootInfo, header_crc32c) == 184);
};

impl KernelBootInfo {
    #[must_use]
    const fn encode_body_const(&self) -> [u8; 184] {
        let mut body = [0u8; 184];
        let _ = write_bytes(&mut body, 0, &self.magic.to_le_bytes());
        let _ = write_bytes(&mut body, 4, &self.abi_version.to_le_bytes());
        let _ = write_bytes(&mut body, 6, &self.arch_id.to_le_bytes());
        let _ = write_bytes(&mut body, 8, &[self.page_shift, self.hw_caps_flags]);
        let _ = write_bytes(&mut body, 10, &self.reserved0.to_le_bytes());
        let _ = write_bytes(&mut body, 12, &self.mem_map_entries.to_le_bytes());
        let _ = write_bytes(&mut body, 16, &self.mem_map_phys_addr.to_le_bytes());
        let _ = write_bytes(&mut body, 24, &self.boot_ring_table_phys.to_le_bytes());
        let _ = write_bytes(&mut body, 32, &self.root_cnode_phys.to_le_bytes());
        let _ = write_bytes(&mut body, 40, &self.hhdm_offset.to_le_bytes());
        let _ = write_bytes(&mut body, 48, &self.acpi_or_dtb_phys.to_le_bytes());
        let _ = write_bytes(&mut body, 56, &self.boot_epoch_secs.to_le_bytes());
        let _ = write_bytes(&mut body, 64, &self.boot_flags.to_le_bytes());
        let _ = write_bytes(&mut body, 72, &self.firmware_attest_phys.to_le_bytes());
        let _ = write_bytes(&mut body, 80, &self.hw_topology_phys.to_le_bytes());
        let _ = write_bytes(&mut body, 88, &self.root_cnode_slot_count.to_le_bytes());
        let _ = write_bytes(
            &mut body,
            92,
            &[self.root_cnode_radix_bits, self.root_cnode_guard_bits],
        );
        let _ = write_bytes(&mut body, 94, &self.boot_ring_count.to_le_bytes());
        let _ = write_bytes(&mut body, 96, &self.entropy_seed);
        let _ = write_bytes(&mut body, 128, &self.mem_map_entry_size.to_le_bytes());
        let _ = write_bytes(&mut body, 130, &self.boot_ring_entry_size.to_le_bytes());
        let _ = write_bytes(&mut body, 132, &self.reserved1.to_le_bytes());
        let _ = write_bytes(&mut body, 136, &self.kernel_cmd_ring_phys.to_le_bytes());
        let _ = write_bytes(&mut body, 144, &self.kernel_cmd_ring_len.to_le_bytes());
        let _ = write_bytes(&mut body, 148, &self.reserved2.to_le_bytes());
        let _ = write_bytes(&mut body, 152, &self.framebuffer_desc_phys.to_le_bytes());
        let _ = write_bytes(&mut body, 160, &self.init_bundle_phys.to_le_bytes());
        let _ = write_bytes(&mut body, 168, &self.init_bundle_len.to_le_bytes());
        let _ = write_bytes(&mut body, 172, &self.reserved3_tail);
        body
    }

    #[must_use]
    pub const fn to_le_bytes_const(&self) -> [u8; 192] {
        let body = self.encode_body_const();
        let crc = crc32c_const(&body);
        let mut out = [0u8; 192];
        let _ = write_bytes(&mut out, 0, &body);
        let _ = write_bytes(&mut out, 184, &crc.to_le_bytes());
        let _ = write_bytes(&mut out, 188, &self.reserved4.to_le_bytes());
        out
    }

    #[must_use]
    pub const fn seal_const(mut self) -> Self {
        let body = self.encode_body_const();
        self.header_crc32c = crc32c_const(&body);
        self
    }

    #[must_use]
    pub fn to_le_bytes(&self) -> [u8; 192] {
        let body = self.encode_body_const();
        let crc = crc32c_abi(&body);
        let mut out = [0u8; 192];
        let _ = write_bytes(&mut out, 0, &body);
        let _ = write_bytes(&mut out, 184, &crc.to_le_bytes());
        let _ = write_bytes(&mut out, 188, &self.reserved4.to_le_bytes());
        out
    }

    #[must_use]
    pub fn from_le_bytes(buf: &[u8; 192]) -> Self {
        let mut entropy_seed = [0u8; 32];
        let mut reserved3_tail = [0u8; 12];
        let _ = write_bytes(&mut entropy_seed, 0, &buf[96..128]);
        let _ = write_bytes(&mut reserved3_tail, 0, &buf[172..184]);
        Self {
            magic: read_u32_le(buf, 0),
            abi_version: read_u16_le(buf, 4),
            arch_id: read_u16_le(buf, 6),
            page_shift: *buf.get(8).unwrap_or(&0),
            hw_caps_flags: *buf.get(9).unwrap_or(&0),
            reserved0: read_u16_le(buf, 10),
            mem_map_entries: read_u32_le(buf, 12),
            mem_map_phys_addr: read_u64_le(buf, 16),
            boot_ring_table_phys: read_u64_le(buf, 24),
            root_cnode_phys: read_u64_le(buf, 32),
            hhdm_offset: read_u64_le(buf, 40),
            acpi_or_dtb_phys: read_u64_le(buf, 48),
            boot_epoch_secs: read_u64_le(buf, 56),
            boot_flags: read_u64_le(buf, 64),
            firmware_attest_phys: read_u64_le(buf, 72),
            hw_topology_phys: read_u64_le(buf, 80),
            root_cnode_slot_count: read_u32_le(buf, 88),
            root_cnode_radix_bits: *buf.get(92).unwrap_or(&0),
            root_cnode_guard_bits: *buf.get(93).unwrap_or(&0),
            boot_ring_count: read_u16_le(buf, 94),
            entropy_seed,
            mem_map_entry_size: read_u16_le(buf, 128),
            boot_ring_entry_size: read_u16_le(buf, 130),
            reserved1: read_u32_le(buf, 132),
            kernel_cmd_ring_phys: read_u64_le(buf, 136),
            kernel_cmd_ring_len: read_u32_le(buf, 144),
            reserved2: read_u32_le(buf, 148),
            framebuffer_desc_phys: read_u64_le(buf, 152),
            init_bundle_phys: read_u64_le(buf, 160),
            init_bundle_len: read_u32_le(buf, 168),
            reserved3_tail,
            header_crc32c: read_u32_le(buf, 184),
            reserved4: read_u32_le(buf, 188),
        }
    }

    fn compute_crc_runtime(&self) -> u32 {
        let mut h = Crc32cHasher::new();
        let w0 = [
            self.magic,
            u32::from(self.abi_version) | (u32::from(self.arch_id) << 16),
            u32::from(self.page_shift)
                | (u32::from(self.hw_caps_flags) << 8)
                | (u32::from(self.reserved0) << 16),
            self.mem_map_entries,
            self.mem_map_phys_addr as u32,
            (self.mem_map_phys_addr >> 32) as u32,
            self.boot_ring_table_phys as u32,
            (self.boot_ring_table_phys >> 32) as u32,
            self.root_cnode_phys as u32,
            (self.root_cnode_phys >> 32) as u32,
            self.hhdm_offset as u32,
            (self.hhdm_offset >> 32) as u32,
            self.acpi_or_dtb_phys as u32,
            (self.acpi_or_dtb_phys >> 32) as u32,
            self.boot_epoch_secs as u32,
            (self.boot_epoch_secs >> 32) as u32,
            self.boot_flags as u32,
            (self.boot_flags >> 32) as u32,
            self.firmware_attest_phys as u32,
            (self.firmware_attest_phys >> 32) as u32,
            self.hw_topology_phys as u32,
            (self.hw_topology_phys >> 32) as u32,
            self.root_cnode_slot_count,
            u32::from(self.root_cnode_radix_bits)
                | (u32::from(self.root_cnode_guard_bits) << 8)
                | (u32::from(self.boot_ring_count) << 16),
        ];
        h.write_u32_words(&w0);
        h.write_bytes(&self.entropy_seed);
        let w1 = [
            u32::from(self.mem_map_entry_size) | (u32::from(self.boot_ring_entry_size) << 16),
            self.reserved1,
            self.kernel_cmd_ring_phys as u32,
            (self.kernel_cmd_ring_phys >> 32) as u32,
            self.kernel_cmd_ring_len,
            self.reserved2,
            self.framebuffer_desc_phys as u32,
            (self.framebuffer_desc_phys >> 32) as u32,
            self.init_bundle_phys as u32,
            (self.init_bundle_phys >> 32) as u32,
            self.init_bundle_len,
        ];
        h.write_u32_words(&w1);
        h.write_bytes(&self.reserved3_tail);
        h.finish()
    }

    /// Encode external read-only boot catalog physical address + metadata into `reserved3_tail`
    /// (`[0..8]=phys`, `[8]=max_pages`, `[9]=protocol_ver`, `[10..12]=flags`) and set
    /// `KERN_BOOT_FLAG_HAS_EXT_CATALOG` without growing `KernelBootInfo` (`192 B`).
    pub const fn set_ext_catalog_desc(
        &mut self,
        phys: u64,
        max_pages: u8,
        protocol_ver: u8,
        flags: u16,
    ) {
        let p = phys.to_le_bytes();
        let f = flags.to_le_bytes();
        self.reserved3_tail = [
            p[0],
            p[1],
            p[2],
            p[3],
            p[4],
            p[5],
            p[6],
            p[7],
            max_pages,
            protocol_ver,
            f[0],
            f[1],
        ];
        self.boot_flags |= KERN_BOOT_FLAG_HAS_EXT_CATALOG;
    }

    /// Decode `(ext_catalog_phys, max_pages, protocol_ver, flags)` when `HAS_EXT_CATALOG` is set.
    #[inline]
    #[must_use]
    pub const fn ext_catalog_desc(&self) -> Option<(u64, u8, u8, u16)> {
        if (self.boot_flags & KERN_BOOT_FLAG_HAS_EXT_CATALOG) == 0 {
            return None;
        }
        let t = self.reserved3_tail;
        let phys = u64::from_le_bytes([t[0], t[1], t[2], t[3], t[4], t[5], t[6], t[7]]);
        let flags = u16::from_le_bytes([t[10], t[11]]);
        Some((phys, t[8], t[9], flags))
    }

    #[cold]
    pub fn validate(&self) -> Result<(), KernelErrorCode> {
        if self.magic != ABI_BOOT_MAGIC {
            return Err(KernelErrorCode::InvalidMagic);
        }
        if self.abi_version != ABI_VERSION {
            return Err(KernelErrorCode::UnsupportedVersion);
        }
        if !matches!(
            self.arch_id,
            KERN_ARCH_X86_64 | KERN_ARCH_AARCH64 | KERN_ARCH_RISCV64
        ) {
            return Err(KernelErrorCode::InvalidField);
        }
        if !matches!(
            self.page_shift,
            ABI_PAGE_SHIFT_4K | ABI_PAGE_SHIFT_64K | ABI_PAGE_SHIFT_2M | ABI_PAGE_SHIFT_1G
        ) {
            return Err(KernelErrorCode::InvalidField);
        }
        if (u32::from(self.hw_caps_flags) & !KERN_HW_CAP_ALL) != 0 {
            return Err(KernelErrorCode::UnknownFlag);
        }
        if (self.boot_flags & !KERN_BOOT_FLAG_ALL) != 0 {
            return Err(KernelErrorCode::UnknownFlag);
        }
        if (self.boot_flags & (KERN_BOOT_FLAG_ZERO_PTY | KERN_BOOT_FLAG_STRICT_ABI))
            != (KERN_BOOT_FLAG_ZERO_PTY | KERN_BOOT_FLAG_STRICT_ABI)
        {
            return Err(KernelErrorCode::InvalidPolicy);
        }
        if self.reserved0 != 0 || self.reserved1 != 0 || self.reserved2 != 0 || self.reserved4 != 0
        {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        if let Some((ext_phys, max_pages, proto_ver, ext_flags)) = self.ext_catalog_desc() {
            if ext_phys == 0
                || !ext_phys.is_multiple_of(ABI_PAGE_BYTES_U64)
                || max_pages == 0
                || usize::from(max_pages) > crate::boot_image_catalog::EXT_CATALOG_MAX_PAGES
            {
                return Err(KernelErrorCode::InvalidField);
            }
            if proto_ver != crate::boot_image_catalog::EXT_CATALOG_PROTO_V1 as u8 {
                return Err(KernelErrorCode::UnsupportedVersion);
            }
            if ext_flags != 0 {
                return Err(KernelErrorCode::UnknownFlag);
            }
        } else if self.reserved3_tail.iter().any(|b| *b != 0) {
            return Err(KernelErrorCode::ReservedNonZero);
        }
        if (self.boot_flags & crate::constants::KERN_BOOT_FLAG_HAS_FRAMEBUFFER) != 0
            && self.framebuffer_desc_phys == 0
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.init_bundle_phys == 0 && self.init_bundle_len != 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if is_all_zero(&self.entropy_seed) {
            return Err(KernelErrorCode::EntropyUnavailable);
        }
        if self.mem_map_phys_addr == 0
            || self.mem_map_entries == 0
            || usize::from(self.mem_map_entry_size) != core::mem::size_of::<MemoryMapEntry>()
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.boot_ring_table_phys == 0
            || self.boot_ring_count == 0
            || usize::from(self.boot_ring_entry_size) != core::mem::size_of::<BootRingTable>()
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.root_cnode_phys == 0
            || self.root_cnode_slot_count < 2
            || self.root_cnode_slot_count > 65_536
            || !self.root_cnode_slot_count.is_power_of_two()
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.root_cnode_radix_bits == 0
            || self.root_cnode_radix_bits > 16
            || self.root_cnode_guard_bits > 32
        {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.firmware_attest_phys == 0 || self.hw_topology_phys == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.compute_crc_runtime() != self.header_crc32c {
            return Err(KernelErrorCode::InvalidCrc);
        }
        Ok(())
    }
}

// ── Consolidated Submodule: `arch_port` ─────────────────────────────────────
/// Pure `ArchPort` hardware abstraction contract (lives in ABI so platform arch crates
/// depend ONLY on `os-abi`; TCB is generic over `P: ArchPort`).
pub mod arch_port {
    use crate::constants::{
        KERN_PAGE_PERM_ALL, KERN_PAGE_PERM_DEVICE, KERN_PAGE_PERM_EXEC, KERN_PAGE_PERM_READ,
        KERN_PAGE_PERM_UNCACHED, KERN_PAGE_PERM_WRITE, KERN_PAGE_PERM_WRITE_COMBINE,
        SVC_APPROVAL_NONCE_BYTES,
    };
    use crate::crypto::is_entropy_healthy;
    use crate::error::KernelErrorCode;

    /// Physical frame identifier (opaque; never exposed to Ring 1).
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct FrameId(pub u64);

    /// Virtual address space identifier.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct VSpaceId(pub u64);

    /// Address space ID pool identifier.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct AsidPoolId(pub u64);

    /// IOMMU domain identifier.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct IommuDomainId(pub u64);

    /// Page permission bitmask.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub struct PagePerms(pub u8);

    impl PagePerms {
        pub const NONE: Self = Self(0);
        pub const READ: Self = Self(KERN_PAGE_PERM_READ);
        pub const WRITE: Self = Self(KERN_PAGE_PERM_WRITE);
        pub const EXEC: Self = Self(KERN_PAGE_PERM_EXEC);
        pub const DEVICE: Self = Self(KERN_PAGE_PERM_DEVICE);
        pub const UNCACHED: Self = Self(KERN_PAGE_PERM_UNCACHED);
        pub const WRITE_COMBINE: Self = Self(KERN_PAGE_PERM_WRITE_COMBINE);

        #[must_use]
        pub const fn is_write_combine(self) -> bool {
            (self.0 & KERN_PAGE_PERM_WRITE_COMBINE) != 0
        }

        #[must_use]
        pub const fn bits(self) -> u8 {
            self.0
        }

        #[must_use]
        pub const fn is_valid(self) -> bool {
            (self.0 & !KERN_PAGE_PERM_ALL) == 0 && self.0 != 0
        }

        #[must_use]
        pub const fn has_write_exec(self) -> bool {
            (self.0 & KERN_PAGE_PERM_WRITE) != 0 && (self.0 & KERN_PAGE_PERM_EXEC) != 0
        }
    }

    /// Arch-neutral monotonic clock domain distinguishing active-only vs sleep-inclusive time.
    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
    pub enum MonotonicClockKind {
        /// Advances only while the host platform is active (used for CPU/scheduling budgets).
        ActiveOnly = 0,
        /// Continues advancing across sleep/suspend (used for lease/approval TTLs and audit).
        IncludeSleep = 1,
    }

    /// Platform hardware port implemented ONLY by audited `os/crates/arch/os-arch-*`
    /// crates. TCB and Ring 1 crates remain `#![forbid(unsafe_code)]`.
    pub trait ArchPort {
        type Error;

        fn zero_frame(&mut self, frame: FrameId) -> Result<(), Self::Error>;
        fn map_frame(
            &mut self,
            vspace: VSpaceId,
            vaddr: u64,
            frame: FrameId,
            page_shift: u8,
            perms: PagePerms,
        ) -> Result<(), Self::Error>;
        fn unmap_range(
            &mut self,
            vspace: VSpaceId,
            vaddr: u64,
            len: u64,
        ) -> Result<(), Self::Error>;
        fn tlb_invalidate_range(
            &mut self,
            vspace: VSpaceId,
            asid: u16,
            vaddr: u64,
            len: u64,
        ) -> Result<(), Self::Error>;
        fn asid_assign(&mut self, vspace: VSpaceId, pool: AsidPoolId) -> Result<u16, Self::Error>;

        fn iommu_map(
            &mut self,
            domain: IommuDomainId,
            iova: u64,
            frame: FrameId,
            len: u64,
            perms: PagePerms,
        ) -> Result<(), Self::Error>;
        fn iommu_unmap(
            &mut self,
            domain: IommuDomainId,
            iova: u64,
            len: u64,
        ) -> Result<(), Self::Error>;
        fn iommu_invalidate(&mut self, domain: IommuDomainId) -> Result<(), Self::Error>;

        fn irq_mask(&mut self, irq: u16) -> Result<(), Self::Error>;
        fn irq_ack(&mut self, irq: u16) -> Result<(), Self::Error>;

        fn smp_fence_acquire(&mut self);
        fn smp_fence_release(&mut self);
        fn ipi_send(&mut self, target_cpu: u16);
        fn fill_random(&mut self, out: &mut [u8]) -> Result<(), Self::Error>;
        fn zeroize_secret(&mut self, bytes: &mut [u8]);
        /// Draw a 16-byte approval nonce validated against `is_entropy_healthy`, zeroizing on error.
        fn draw_healthy_nonce_16(
            &mut self,
        ) -> Result<[u8; SVC_APPROVAL_NONCE_BYTES], KernelErrorCode> {
            let mut entropy = [0u8; SVC_APPROVAL_NONCE_BYTES];
            if self.fill_random(&mut entropy).is_err() || !is_entropy_healthy(&entropy) {
                self.zeroize_secret(&mut entropy);
                return Err(KernelErrorCode::EntropyUnavailable);
            }
            Ok(entropy)
        }
        fn monotonic_ticks(&mut self) -> u64;
        /// Read the requested monotonic clock domain (`ActiveOnly` vs `IncludeSleep`).
        fn monotonic_ticks_kind(&mut self, _kind: MonotonicClockKind) -> u64 {
            self.monotonic_ticks()
        }
        /// Compute CRC32C using integer-only hardware acceleration when available (zero SIMD/FPU).
        fn crc32c_hw(&self, bytes: &[u8]) -> u32 {
            crate::codec::crc32c_abi(bytes)
        }
        /// Commit a Ring-1-sealed Merkle root digest into platform tamper-evident storage / PCR.
        fn audit_root_extend(&mut self, root_digest: &[u8; 32]) -> Result<(), Self::Error>;
    }

    /// Platform-implemented fail-closed ArchPort for host simulation/tests.
    #[derive(Debug, Default)]
    pub struct ArchStub;

    impl ArchPort for ArchStub {
        type Error = KernelErrorCode;

        fn zero_frame(&mut self, _frame: FrameId) -> Result<(), Self::Error> {
            Err(KernelErrorCode::UnsupportedArch)
        }

        fn map_frame(
            &mut self,
            _vspace: VSpaceId,
            _vaddr: u64,
            _frame: FrameId,
            _page_shift: u8,
            _perms: PagePerms,
        ) -> Result<(), Self::Error> {
            Err(KernelErrorCode::UnsupportedArch)
        }

        fn unmap_range(
            &mut self,
            _vspace: VSpaceId,
            _vaddr: u64,
            _len: u64,
        ) -> Result<(), Self::Error> {
            Err(KernelErrorCode::UnsupportedArch)
        }

        fn tlb_invalidate_range(
            &mut self,
            _vspace: VSpaceId,
            _asid: u16,
            _vaddr: u64,
            _len: u64,
        ) -> Result<(), Self::Error> {
            Err(KernelErrorCode::UnsupportedArch)
        }

        fn asid_assign(
            &mut self,
            _vspace: VSpaceId,
            _pool: AsidPoolId,
        ) -> Result<u16, Self::Error> {
            Err(KernelErrorCode::UnsupportedArch)
        }

        fn iommu_map(
            &mut self,
            _domain: IommuDomainId,
            _iova: u64,
            _frame: FrameId,
            _len: u64,
            _perms: PagePerms,
        ) -> Result<(), Self::Error> {
            Err(KernelErrorCode::UnsupportedArch)
        }

        fn iommu_unmap(
            &mut self,
            _domain: IommuDomainId,
            _iova: u64,
            _len: u64,
        ) -> Result<(), Self::Error> {
            Err(KernelErrorCode::UnsupportedArch)
        }

        fn iommu_invalidate(&mut self, _domain: IommuDomainId) -> Result<(), Self::Error> {
            Err(KernelErrorCode::UnsupportedArch)
        }

        fn irq_mask(&mut self, _irq: u16) -> Result<(), Self::Error> {
            Err(KernelErrorCode::UnsupportedArch)
        }

        fn irq_ack(&mut self, _irq: u16) -> Result<(), Self::Error> {
            Err(KernelErrorCode::UnsupportedArch)
        }

        fn smp_fence_acquire(&mut self) {}

        fn smp_fence_release(&mut self) {}

        fn ipi_send(&mut self, _target_cpu: u16) {}

        fn fill_random(&mut self, _out: &mut [u8]) -> Result<(), Self::Error> {
            Err(KernelErrorCode::EntropyUnavailable)
        }

        fn zeroize_secret(&mut self, bytes: &mut [u8]) {
            for b in bytes {
                *b = 0;
            }
        }

        fn monotonic_ticks(&mut self) -> u64 {
            0
        }

        fn audit_root_extend(&mut self, _root_digest: &[u8; 32]) -> Result<(), Self::Error> {
            Err(KernelErrorCode::UnsupportedArch)
        }
    }

    /// High-cohesion Ring 0 core interrupt controller driver port (LAPIC / x2APIC / IOAPIC / GIC).
    pub trait InterruptCtrlPort {
        fn mask_irq(&mut self, irq: u16) -> Result<(), KernelErrorCode>;
        fn ack_irq(&mut self, irq: u16) -> Result<(), KernelErrorCode>;
        fn send_fixed_ipi(&mut self, target_cpu: u16);
    }

    /// High-cohesion Ring 0 core monotonic clock / hardware timer driver port (TSC / HPET / GenericTimer).
    pub trait MonotonicTimerPort {
        fn read_ticks(&mut self, kind: MonotonicClockKind) -> u64;
    }

    /// High-cohesion Ring 0 read-only root bus discovery driver port (PCIe ECAM / DeviceTree / ACPI).
    pub trait BusRootScanPort {
        fn scan_root_devices(
            &self,
            start_uid: u32,
            out: &mut [crate::device_abi::DeviceDesc],
        ) -> Result<usize, KernelErrorCode>;
    }
}
