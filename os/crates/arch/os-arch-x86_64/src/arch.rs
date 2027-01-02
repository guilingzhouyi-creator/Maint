//! `ArchPort` implementation for x86_64 (minimal audited boot skeleton, fail-closed).

use os_abi::arch_port::{
    ArchPort, AsidPoolId, FrameId, IommuDomainId, MonotonicClockKind, PagePerms, VSpaceId,
};
use os_abi::crypto::is_entropy_healthy;
use os_abi::error::KernelErrorCode;

use crate::apic::{LapicIpiKind, LocalApic, LocalApicMode, ioapic_mask_irq};
use crate::cpu::CpuFeatures;
use crate::crc_hw::crc32c_gpr;
use crate::iommu::VtdHardwareUnit;
use crate::paging;
use crate::time::DualMonotonicClock;

/// Maximum explicitly registered VSpace roots in the minimal boot skeleton.
const MAX_VSPACES: usize = 8;

/// Dedicated Fixed-IPI vector for SMP TLB shootdowns (vectors `0x00..0x1F` are CPU exceptions).
pub const TLB_SHOOTDOWN_IPI_VECTOR: u8 = 0xFE;

/// Encode xAPIC `(ICR_HIGH, ICR_LOW)` for a Fixed IPI (Delivery Mode `0b000`, Level Assert,
/// Physical destination). Never encodes INIT (`0b101` / `0x4500`) which resets target CPUs.
pub const fn encode_fixed_ipi_icr(
    target_cpu: u16,
    vector: u8,
) -> Result<(u32, u32), KernelErrorCode> {
    if target_cpu >= 256 || vector < 0x20 {
        return Err(KernelErrorCode::InvalidField);
    }
    let icr_high = (target_cpu as u32) << 24;
    let icr_low = 0x0000_4000u32 | (vector as u32);
    Ok((icr_high, icr_low))
}

/// Minimal complete x86_64 `ArchPort` skeleton with explicit multi-VSpace table support.
///
/// Boot contract: `hhdm_offset` and `pml4_phys` are 4 KiB-aligned non-zero addresses, and
/// `[hhdm_offset, hhdm_offset + phys_range)` maps all physical memory (including the page
/// tables and any MMIO bases supplied for LAPIC/IOAPIC). Unregistered VSpaces and IOMMU
/// operations remain strictly fail-closed (`Unsupported`).
#[derive(Debug, Clone, Copy)]
pub struct X86_64Arch {
    hhdm_offset: u64,
    pml4_phys: u64,
    vspaces: [(u64, u64); MAX_VSPACES],
    lapic_base: Option<u64>,
    ioapic_base: Option<u64>,
    cpu_features: CpuFeatures,
    next_asid: u32,
    clock: DualMonotonicClock,
    vtd: Option<VtdHardwareUnit<32, 16>>,
    last_audit_root: [u8; 32],
    audit_root_epochs: u64,
    cpu_apic_ids: [u32; 8],
}

impl X86_64Arch {
    /// Construct an x86_64 arch port for the minimal boot skeleton (`VSpaceId(1)` pre-bound).
    #[must_use]
    pub const fn new(
        hhdm_offset: u64,
        pml4_phys: u64,
        lapic_base: Option<u64>,
        ioapic_base: Option<u64>,
        cpu_features: CpuFeatures,
    ) -> Self {
        let mut vspaces = [(0u64, 0u64); MAX_VSPACES];
        vspaces[0] = (1, pml4_phys);
        Self {
            hhdm_offset,
            pml4_phys,
            vspaces,
            lapic_base,
            ioapic_base,
            cpu_features,
            next_asid: 1,
            clock: DualMonotonicClock::new(),
            vtd: None,
            last_audit_root: [0u8; 32],
            audit_root_epochs: 0,
            cpu_apic_ids: [0, 1, 2, 3, 4, 5, 6, 7],
        }
    }

    /// Bind logical CPU index (`0..8`) to its real ACPI MADT hardware APIC ID for IPI routing.
    pub fn set_cpu_apic_id(&mut self, logical_cpu: usize, hw_apic_id: u32) {
        if logical_cpu < self.cpu_apic_ids.len() {
            self.cpu_apic_ids[logical_cpu] = hw_apic_id;
        }
    }

    #[must_use]
    pub const fn cpu_features(&self) -> CpuFeatures {
        self.cpu_features
    }

    /// Resolve active Local APIC transport (`X2ApicMsr` when CPUID advertises x2APIC, else `XApicMmio`).
    pub const fn lapic_mode(&self) -> Result<LocalApicMode, KernelErrorCode> {
        match LocalApic::select_mode(self.cpu_features, self.lapic_base) {
            Ok(lapic) => Ok(lapic.mode()),
            Err(err) => Err(err),
        }
    }

    /// Explicitly attach a verified Intel VT-d / AMD-Vi hardware remapping unit (DRHD).
    /// Until attached, IOMMU calls stay strictly fail-closed (`Unsupported`).
    pub fn attach_vtd_unit(&mut self, unit: VtdHardwareUnit<32, 16>) {
        self.vtd = Some(unit);
    }

    #[must_use]
    pub const fn vtd_unit(&self) -> Option<&VtdHardwareUnit<32, 16>> {
        self.vtd.as_ref()
    }

    /// Record elapsed sleep duration so `MonotonicClockKind::IncludeSleep` advances across sleep.
    pub fn account_sleep_ticks(&mut self, sleep_ticks: u64) {
        self.clock.account_sleep_delta(sleep_ticks);
    }

    /// Explicitly register an additional VSpace root PML4 (4 KiB-aligned, non-zero).
    pub fn register_vspace(
        &mut self,
        vspace: VSpaceId,
        pml4_phys: u64,
    ) -> Result<(), KernelErrorCode> {
        if vspace.0 == 0 || pml4_phys == 0 || !pml4_phys.is_multiple_of(paging::PAGE_BYTES) {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.vspaces.iter().any(|&(id, _)| id == vspace.0) {
            return Err(KernelErrorCode::ProviderConflict);
        }
        let Some(slot) = self.vspaces.iter_mut().find(|(id, _)| *id == 0) else {
            return Err(KernelErrorCode::QuotaExceeded);
        };
        *slot = (vspace.0, pml4_phys);
        Ok(())
    }

    fn pml4_for_vspace(&self, vspace: VSpaceId) -> Result<u64, KernelErrorCode> {
        if vspace.0 == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        self.vspaces
            .iter()
            .find(|&&(id, _)| id == vspace.0)
            .map(|&(_, pml4)| pml4)
            .ok_or(KernelErrorCode::Unsupported)
    }

    #[must_use]
    pub const fn hhdm_offset(&self) -> u64 {
        self.hhdm_offset
    }

    #[must_use]
    pub const fn pml4_phys(&self) -> u64 {
        self.pml4_phys
    }

    /// Latest sealed audit Merkle root digest committed via `audit_root_extend`.
    #[must_use]
    pub const fn last_audit_root(&self) -> [u8; 32] {
        self.last_audit_root
    }

    /// Monotonic count of Ring 1 Merkle roots extended into platform state.
    #[must_use]
    pub const fn audit_root_epochs(&self) -> u64 {
        self.audit_root_epochs
    }

    fn validate_mmio(base: u64) -> Result<(), KernelErrorCode> {
        if base == 0 || !base.is_multiple_of(16) {
            return Err(KernelErrorCode::UnsupportedArch);
        }
        Ok(())
    }

    fn rdrand64() -> Result<u64, KernelErrorCode> {
        if !crate::cpu::CpuFeatures::detect().has_rdrand() {
            return Err(KernelErrorCode::EntropyUnavailable);
        }
        for _ in 0..8 {
            let mut value = 0u64;
            // SAFETY: RDRAND support was verified via cached CPUID leaf 1 ECX bit 30; destination
            // pointer is a valid stack slot and hardware sets CF via return value.
            let ok = unsafe { core::arch::x86_64::_rdrand64_step(&mut value) };
            if ok != 0 {
                return Ok(value);
            }
        }
        Err(KernelErrorCode::EntropyUnavailable)
    }

    fn read_tsc() -> u64 {
        // SAFETY: RDTSC is architecturally available on x86_64 and has no memory operands.
        unsafe { core::arch::x86_64::_rdtsc() }
    }

    /// Derive a 256-bit boot entropy seed by mixing `base_digest`, `RDTSC`, and up to 32 bytes
    /// of NIST SP 800-90B health-checked hardware `RDRAND` output via `SHA-256`.
    /// Returns `(seed, true)` when live hardware RNG passed health validation, or `(seed, false)`
    /// with deterministic `base_digest ^ RDTSC` mixing when running on a CPU without `RDRAND`.
    #[cold]
    #[must_use]
    pub fn derive_boot_entropy_seed(base_digest: &[u8; 32]) -> ([u8; 32], bool) {
        let mut hw_buf = [0u8; 32];
        let mut words = [0u64; 4];
        let mut hw_ok = true;
        for (idx, slot) in words.iter_mut().enumerate() {
            match Self::rdrand64() {
                Ok(w) => {
                    *slot = w;
                    hw_buf[idx * 8..(idx + 1) * 8].copy_from_slice(&w.to_le_bytes());
                }
                Err(_) => {
                    hw_ok = false;
                    break;
                }
            }
        }
        let stuck_u64 = words[0] == words[1] && words[1] == words[2] && words[2] == words[3];
        if !hw_ok || stuck_u64 || !is_entropy_healthy(&hw_buf) {
            hw_ok = false;
            hw_buf = [0u8; 32];
        }
        let tsc = Self::read_tsc();
        let mut hasher = os_abi::crypto::Sha256::new();
        hasher.update(b"gateos.boot.entropy.v1\0");
        hasher.update(base_digest);
        hasher.update(&tsc.to_le_bytes());
        hasher.update(&[u8::from(hw_ok)]);
        hasher.update(&hw_buf);
        (hasher.finalize(), hw_ok)
    }
}

impl ArchPort for X86_64Arch {
    type Error = KernelErrorCode;

    fn zero_frame(&mut self, frame: FrameId) -> Result<(), Self::Error> {
        paging::zero_frame(self.hhdm_offset, frame)
    }

    fn map_frame(
        &mut self,
        vspace: VSpaceId,
        vaddr: u64,
        frame: FrameId,
        page_shift: u8,
        perms: PagePerms,
    ) -> Result<(), Self::Error> {
        let pml4 = self.pml4_for_vspace(vspace)?;
        paging::map_page(
            self.hhdm_offset,
            pml4,
            vspace,
            vaddr,
            frame,
            page_shift,
            perms,
        )
    }

    fn unmap_range(&mut self, vspace: VSpaceId, vaddr: u64, len: u64) -> Result<(), Self::Error> {
        let pml4 = self.pml4_for_vspace(vspace)?;
        paging::unmap_range(self.hhdm_offset, pml4, vspace, vaddr, len)
    }

    #[cold]
    fn tlb_invalidate_range(
        &mut self,
        vspace: VSpaceId,
        _asid: u16,
        vaddr: u64,
        len: u64,
    ) -> Result<(), Self::Error> {
        let pml4 = self.pml4_for_vspace(vspace)?;
        paging::validate_paging_config(self.hhdm_offset, pml4)?;
        paging::invalidate_range_for_active(self.pml4_phys, pml4, vaddr, len)
    }

    fn asid_assign(&mut self, vspace: VSpaceId, pool: AsidPoolId) -> Result<u16, Self::Error> {
        if vspace.0 == 0 || pool.0 == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if self.next_asid > u32::from(u16::MAX) {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        let asid = self.next_asid as u16;
        self.next_asid = self.next_asid.saturating_add(1);
        Ok(asid)
    }

    fn iommu_map(
        &mut self,
        domain: IommuDomainId,
        iova: u64,
        frame: FrameId,
        len: u64,
        perms: PagePerms,
    ) -> Result<(), Self::Error> {
        if domain.0 == 0
            || iova == 0
            || !iova.is_multiple_of(paging::PAGE_BYTES)
            || frame.0 == 0
            || !frame.0.is_multiple_of(paging::PAGE_BYTES)
            || len == 0
            || !len.is_multiple_of(paging::PAGE_BYTES)
            || !perms.is_valid()
            || perms.has_write_exec()
        {
            return Err(KernelErrorCode::InvalidField);
        }
        let Some(vtd) = self.vtd.as_mut() else {
            return Err(KernelErrorCode::Unsupported);
        };
        vtd.map_dma(domain, iova, frame, len, perms)
    }

    fn iommu_unmap(
        &mut self,
        domain: IommuDomainId,
        iova: u64,
        len: u64,
    ) -> Result<(), Self::Error> {
        if domain.0 == 0 || iova == 0 || len == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let Some(vtd) = self.vtd.as_mut() else {
            return Err(KernelErrorCode::Unsupported);
        };
        vtd.unmap_dma(domain, iova, len)
    }

    fn iommu_invalidate(&mut self, domain: IommuDomainId) -> Result<(), Self::Error> {
        if domain.0 == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        let Some(vtd) = self.vtd.as_mut() else {
            return Err(KernelErrorCode::Unsupported);
        };
        vtd.invalidate_domain(domain)
    }

    fn irq_mask(&mut self, irq: u16) -> Result<(), Self::Error> {
        if irq == 0 || irq >= 24 {
            return Err(KernelErrorCode::InvalidField);
        }
        let Some(base) = self.ioapic_base else {
            return Err(KernelErrorCode::UnsupportedArch);
        };
        Self::validate_mmio(base)?;
        // SAFETY: `base` is validated HHDM-mapped IOAPIC MMIO from boot contract.
        unsafe { ioapic_mask_irq(base, irq) }
    }

    fn irq_ack(&mut self, irq: u16) -> Result<(), Self::Error> {
        if irq == 0 || irq > 1023 {
            return Err(KernelErrorCode::InvalidField);
        }
        let lapic = LocalApic::select_mode(self.cpu_features, self.lapic_base)?;
        if let LocalApicMode::XApicMmio { virt_base } = lapic.mode() {
            Self::validate_mmio(virt_base)?;
        }
        // SAFETY: Selected LAPIC uses CPUID-verified x2APIC MSRs or validated HHDM-mapped xAPIC MMIO.
        unsafe { lapic.send_eoi() };
        Ok(())
    }

    fn smp_fence_acquire(&mut self) {
        core::sync::atomic::fence(core::sync::atomic::Ordering::Acquire);
    }

    fn smp_fence_release(&mut self) {
        core::sync::atomic::fence(core::sync::atomic::Ordering::Release);
    }

    #[cold]
    fn ipi_send(&mut self, target_cpu: u16) {
        let apic_id = self
            .cpu_apic_ids
            .get(usize::from(target_cpu))
            .copied()
            .unwrap_or_else(|| u32::from(target_cpu));
        if encode_fixed_ipi_icr(apic_id.min(255) as u16, TLB_SHOOTDOWN_IPI_VECTOR).is_err() {
            return;
        }
        let Ok(lapic) = LocalApic::select_mode(self.cpu_features, self.lapic_base) else {
            return;
        };
        if let LocalApicMode::XApicMmio { virt_base } = lapic.mode()
            && Self::validate_mmio(virt_base).is_err()
        {
            return;
        }
        // SAFETY: Selected LAPIC uses CPUID-verified x2APIC MSRs or validated HHDM-mapped xAPIC MMIO.
        unsafe { lapic.send_ipi(apic_id, LapicIpiKind::Fixed(TLB_SHOOTDOWN_IPI_VECTOR)) };
    }

    fn fill_random(&mut self, out: &mut [u8]) -> Result<(), Self::Error> {
        if out.is_empty() {
            return Err(KernelErrorCode::InvalidLength);
        }
        let mut pos = 0usize;
        while pos < out.len() {
            let word = match Self::rdrand64() {
                Ok(word) => word,
                Err(err) => {
                    self.zeroize_secret(out);
                    return Err(err);
                }
            };
            let bytes = word.to_le_bytes();
            let take = (out.len() - pos).min(8);
            if let Some(dst) = out.get_mut(pos..pos + take) {
                dst.copy_from_slice(&bytes[..take]);
            }
            pos += take;
        }
        if out.len() < 8 || !is_entropy_healthy(out) {
            self.zeroize_secret(out);
            return Err(KernelErrorCode::EntropyUnavailable);
        }
        Ok(())
    }

    fn zeroize_secret(&mut self, bytes: &mut [u8]) {
        for b in bytes.iter_mut() {
            // SAFETY: `b` is a valid mutable reference-derived pointer; volatile write of 0
            // prevents compiler elision of secret wiping.
            unsafe { core::ptr::write_volatile(b as *mut u8, 0) };
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }

    fn monotonic_ticks(&mut self) -> u64 {
        self.clock.sample_active(Self::read_tsc())
    }

    fn monotonic_ticks_kind(&mut self, kind: MonotonicClockKind) -> u64 {
        self.clock.read_kind(Self::read_tsc(), kind)
    }

    fn crc32c_hw(&self, bytes: &[u8]) -> u32 {
        crc32c_gpr(bytes)
    }

    /// Record a Ring 1 Merkle root checkpoint in platform state (RAM accumulator until TPM2 PCR is bound).
    fn audit_root_extend(&mut self, root_digest: &[u8; 32]) -> Result<(), Self::Error> {
        let next = self
            .audit_root_epochs
            .checked_add(1)
            .ok_or(KernelErrorCode::ReceiptSeqOverflow)?;
        self.last_audit_root = *root_digest;
        self.audit_root_epochs = next;
        Ok(())
    }
}

impl os_abi::arch_port::InterruptCtrlPort for X86_64Arch {
    fn mask_irq(&mut self, irq: u16) -> Result<(), KernelErrorCode> {
        <Self as ArchPort>::irq_mask(self, irq)
    }

    fn ack_irq(&mut self, irq: u16) -> Result<(), KernelErrorCode> {
        <Self as ArchPort>::irq_ack(self, irq)
    }

    fn send_fixed_ipi(&mut self, target_cpu: u16) {
        <Self as ArchPort>::ipi_send(self, target_cpu);
    }
}

impl os_abi::arch_port::MonotonicTimerPort for X86_64Arch {
    fn read_ticks(&mut self, kind: MonotonicClockKind) -> u64 {
        <Self as ArchPort>::monotonic_ticks_kind(self, kind)
    }
}

// ── Consolidated Submodule: `mmio` ─────────────────────────────────────
/// Bounds-checked, naturally aligned MMIO register window (`crypto_serial_core` bucket: 2 unsafe).
///
/// Works identically over Ring 0 higher-half UC mappings and CPL3 user-mapped device BAR pages
/// because it uses strictly volatile memory loads/stores with zero privileged instructions.
pub mod mmio {
    use core::sync::atomic::{Ordering, fence};

    use os_abi::block_abi::{DmaRegionPort, MmioWidth, MmioWindowPort};
    use os_abi::error::KernelErrorCode;

    /// Validated MMIO register aperture (`[base_va, base_va + len)`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct CheckedMmioWindow {
        base_va: u64,
        len: usize,
    }

    impl CheckedMmioWindow {
        /// Construct a validated MMIO window covering `[base_va, base_va + len)`.
        ///
        /// # Safety
        /// Caller guarantees `[base_va, base_va + len)` is mapped readable/writable as uncached
        /// device MMIO (`PTE_PCD | PTE_PWT`, `PTE_NX`) for the lifetime of this window.
        pub const fn new_checked(base_va: u64, len: usize) -> Result<Self, KernelErrorCode> {
            if base_va == 0 || len == 0 {
                return Err(KernelErrorCode::InvalidField);
            }
            if base_va.checked_add(len as u64).is_none() {
                return Err(KernelErrorCode::InvalidField);
            }
            Ok(Self { base_va, len })
        }

        #[inline]
        pub const fn base_va(&self) -> u64 {
            self.base_va
        }

        /// Derive a strict sub-window `[sub_offset, sub_offset + sub_len)` within this BAR aperture.
        pub const fn subwindow(
            &self,
            sub_offset: usize,
            sub_len: usize,
        ) -> Result<Self, KernelErrorCode> {
            if sub_len == 0 {
                return Err(KernelErrorCode::InvalidField);
            }
            let Some(end) = sub_offset.checked_add(sub_len) else {
                return Err(KernelErrorCode::InvalidField);
            };
            if end > self.len {
                return Err(KernelErrorCode::InvalidField);
            }
            let Some(base_va) = self.base_va.checked_add(sub_offset as u64) else {
                return Err(KernelErrorCode::InvalidField);
            };
            Ok(Self {
                base_va,
                len: sub_len,
            })
        }

        #[inline]
        const fn checked_reg_addr(
            &self,
            offset: usize,
            width: MmioWidth,
        ) -> Result<u64, KernelErrorCode> {
            let bytes = width.bytes();
            if (offset & (bytes - 1)) != 0 {
                return Err(KernelErrorCode::InvalidField);
            }
            let Some(end) = offset.checked_add(bytes) else {
                return Err(KernelErrorCode::InvalidField);
            };
            if end > self.len {
                return Err(KernelErrorCode::InvalidField);
            }
            match self.base_va.checked_add(offset as u64) {
                Some(addr) => Ok(addr),
                None => Err(KernelErrorCode::InvalidField),
            }
        }
    }

    impl MmioWindowPort for CheckedMmioWindow {
        #[inline]
        fn len(&self) -> usize {
            self.len
        }

        #[inline]
        fn read(&self, offset: usize, width: MmioWidth) -> Result<u64, KernelErrorCode> {
            let addr = self.checked_reg_addr(offset, width)?;
            // SAFETY: `checked_reg_addr` verified natural alignment and `[offset, offset + width) <= len`
            // inside a caller-validated UC device MMIO mapping; volatile load never escapes pointers.
            let val = unsafe {
                match width {
                    MmioWidth::U8 => u64::from(core::ptr::read_volatile(addr as *const u8)),
                    MmioWidth::U16 => u64::from(core::ptr::read_volatile(addr as *const u16)),
                    MmioWidth::U32 => u64::from(core::ptr::read_volatile(addr as *const u32)),
                    MmioWidth::U64 => core::ptr::read_volatile(addr as *const u64),
                }
            };
            Ok(val)
        }

        #[inline]
        fn write(
            &self,
            offset: usize,
            width: MmioWidth,
            value: u64,
        ) -> Result<(), KernelErrorCode> {
            let addr = self.checked_reg_addr(offset, width)?;
            // SAFETY: `checked_reg_addr` verified natural alignment and `[offset, offset + width) <= len`
            // inside a caller-validated UC device MMIO mapping; volatile store preserves register order.
            unsafe {
                match width {
                    MmioWidth::U8 => core::ptr::write_volatile(addr as *mut u8, value as u8),
                    MmioWidth::U16 => core::ptr::write_volatile(addr as *mut u16, value as u16),
                    MmioWidth::U32 => core::ptr::write_volatile(addr as *mut u32, value as u32),
                    MmioWidth::U64 => core::ptr::write_volatile(addr as *mut u64, value),
                }
            }
            Ok(())
        }
    }

    /// Bounded zero-unsafe `DmaRegionPort` adapter backed by [`CheckedMmioWindow`].
    ///
    /// Enables `#![forbid(unsafe_code)]` isolated CPL3 drivers (`BLKDRV`/`GPUDRV`/`INPUTDRV`)
    /// to operate over Ring 0-mapped VT-d DMA pages with zero duplicated adapter modules.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct WindowDmaRegion {
        iova_base: u64,
        win: CheckedMmioWindow,
    }

    impl WindowDmaRegion {
        /// Construct a page-aligned DMA region over a validated user-mapped window.
        pub const fn new(iova_base: u64, win: CheckedMmioWindow) -> Result<Self, KernelErrorCode> {
            if iova_base == 0 || !os_abi::constants::is_page_aligned(iova_base) {
                return Err(KernelErrorCode::InvalidField);
            }
            Ok(Self { iova_base, win })
        }
    }

    impl DmaRegionPort for WindowDmaRegion {
        #[inline]
        fn iova_base(&self) -> u64 {
            self.iova_base
        }

        #[inline]
        fn len(&self) -> usize {
            self.win.len()
        }

        fn read_bytes(&self, offset: usize, dst: &mut [u8]) -> Result<(), KernelErrorCode> {
            let end = offset
                .checked_add(dst.len())
                .ok_or(KernelErrorCode::InvalidField)?;
            if end > self.win.len() {
                return Err(KernelErrorCode::BufferTooSmall);
            }
            let mut i = 0usize;
            while i < dst.len() {
                let off = offset + i;
                if (off & 7) == 0 && (dst.len() - i) >= 8 {
                    let w = self.win.read(off, MmioWidth::U64)?;
                    dst[i..i + 8].copy_from_slice(&w.to_le_bytes());
                    i += 8;
                } else {
                    dst[i] = self.win.read(off, MmioWidth::U8)? as u8;
                    i += 1;
                }
            }
            Ok(())
        }

        fn write_bytes(&mut self, offset: usize, src: &[u8]) -> Result<(), KernelErrorCode> {
            let end = offset
                .checked_add(src.len())
                .ok_or(KernelErrorCode::InvalidField)?;
            if end > self.win.len() {
                return Err(KernelErrorCode::BufferTooSmall);
            }
            let mut i = 0usize;
            while i < src.len() {
                let off = offset + i;
                if (off & 7) == 0 && (src.len() - i) >= 8 {
                    let w = u64::from_le_bytes([
                        src[i],
                        src[i + 1],
                        src[i + 2],
                        src[i + 3],
                        src[i + 4],
                        src[i + 5],
                        src[i + 6],
                        src[i + 7],
                    ]);
                    self.win.write(off, MmioWidth::U64, w)?;
                    i += 8;
                } else {
                    self.win.write(off, MmioWidth::U8, u64::from(src[i]))?;
                    i += 1;
                }
            }
            Ok(())
        }

        #[inline]
        fn fence_release(&self) {
            fence(Ordering::Release);
        }

        #[inline]
        fn fence_acquire(&self) {
            fence(Ordering::Acquire);
        }
    }
}
