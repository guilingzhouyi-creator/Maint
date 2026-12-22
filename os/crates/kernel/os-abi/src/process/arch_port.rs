//! Pure `ArchPort` hardware abstraction contract (lives in ABI so platform arch crates
//! depend ONLY on `os-abi`; TCB is generic over `P: ArchPort`).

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
    fn unmap_range(&mut self, vspace: VSpaceId, vaddr: u64, len: u64) -> Result<(), Self::Error>;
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
    fn draw_healthy_nonce_16(&mut self) -> Result<[u8; SVC_APPROVAL_NONCE_BYTES], KernelErrorCode> {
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

    fn asid_assign(&mut self, _vspace: VSpaceId, _pool: AsidPoolId) -> Result<u16, Self::Error> {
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
