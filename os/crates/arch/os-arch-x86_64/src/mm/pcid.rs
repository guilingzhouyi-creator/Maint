//! 12-bit x86_64 PCID (`1..=4095`) allocator, per-CPU LRU PCID cache (`CR3_PCID_NO_FLUSH`),
//! and hardware `INVPCID` selective TLB invalidation.

use os_abi::bitset_pool::valid_mask_u64;
use os_abi::error::KernelErrorCode;

#[cfg(all(target_arch = "x86_64", not(miri)))]
use crate::cpu::CpuFeatures;
use crate::paging::PAGE_BYTES;

/// Maximum hardware 12-bit x86_64 PCID (`0` is reserved for kernel/boot).
pub const MAX_PCID: u16 = 4095;
/// CR3 bit 63: preserve TLB entries tagged with this PCID when switching CR3.
pub const CR3_PCID_NO_FLUSH: u64 = 1 << 63;

/// Encode a 4 KiB-aligned PML4 physical address + 12-bit PCID into a CR3 value.
pub const fn encode_cr3_with_pcid(
    pml4_phys: u64,
    pcid: u16,
    no_flush: bool,
) -> Result<u64, KernelErrorCode> {
    if pml4_phys == 0 || !pml4_phys.is_multiple_of(PAGE_BYTES) || pcid > MAX_PCID {
        return Err(KernelErrorCode::InvalidField);
    }
    let mut val = (pml4_phys & os_abi::constants::ABI_PAGE_FRAME_MASK_52) | (pcid as u64);
    if no_flush {
        val |= CR3_PCID_NO_FLUSH;
    }
    Ok(val)
}

/// Monotonic 12-bit PCID pool with epoch wrap detection (forces global flush on wrap).
#[derive(Debug, Clone, Copy)]
pub struct PcidPool {
    next_pcid: u16,
    generation: u64,
}

impl Default for PcidPool {
    fn default() -> Self {
        Self::new()
    }
}

impl PcidPool {
    /// All-zero `.bss` sentinel (`0 B` ELF `.data`); first `allocate()` initializes `(1, 1)`.
    pub const ZERO: Self = Self {
        next_pcid: 0,
        generation: 0,
    };

    #[must_use]
    pub const fn new() -> Self {
        Self {
            next_pcid: 1,
            generation: 1,
        }
    }

    #[must_use]
    pub const fn generation(&self) -> u64 {
        if self.generation == 0 {
            1
        } else {
            self.generation
        }
    }

    /// Allocate the next PCID (`(pcid, needs_global_tlb_flush)`).
    pub fn allocate(&mut self) -> Result<(u16, bool), KernelErrorCode> {
        if self.next_pcid == 0 {
            self.next_pcid = 1;
            self.generation = 1;
        }
        if self.next_pcid > MAX_PCID {
            self.generation = self
                .generation
                .checked_add(1)
                .ok_or(KernelErrorCode::QuotaExceeded)?;
            self.next_pcid = 2;
            return Ok((1, true));
        }
        let pcid = self.next_pcid;
        self.next_pcid = self.next_pcid.saturating_add(1);
        Ok((pcid, false))
    }
}

/// Hardware CR3 switch plan emitted by [`PerCpuPcidCache`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PcidSwitchPlan {
    pub pcid: u16,
    pub cr3_value: u64,
    pub flush_pcid_tlb: bool,
    pub cache_hit: bool,
}

/// Cache-line-aligned per-CPU DOD SoA LRU PCID cache (`SLOTS <= 64`).
///
/// Maps hot `VSpaceId`s to stable hardware PCIDs `1..=SLOTS` so recurring address-space switches
/// set `CR3_PCID_NO_FLUSH` (`bit 63`), eliminating TLB flushes on context switch.
#[repr(C, align(64))]
#[derive(Debug, Clone)]
pub struct PerCpuPcidCache<const SLOTS: usize = 16> {
    used_mask: u64,
    clock: u64,
    hits: u64,
    misses: u64,
    vspace_ids: [u64; SLOTS],
    last_use: [u64; SLOTS],
}

impl<const SLOTS: usize> Default for PerCpuPcidCache<SLOTS> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const SLOTS: usize> PerCpuPcidCache<SLOTS> {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            used_mask: 0,
            clock: 0,
            hits: 0,
            misses: 0,
            vspace_ids: [0u64; SLOTS],
            last_use: [0u64; SLOTS],
        }
    }

    #[inline(always)]
    #[must_use]
    pub const fn hits(&self) -> u64 {
        self.hits
    }

    #[inline(always)]
    #[must_use]
    pub const fn misses(&self) -> u64 {
        self.misses
    }

    /// Resolve or LRU-allocate a hardware PCID for `(vspace_id, pml4_phys)`.
    /// Cache hits emit `CR3_PCID_NO_FLUSH` (`flush_pcid_tlb = false`).
    #[inline]
    pub fn plan_switch(
        &mut self,
        vspace_id: u64,
        pml4_phys: u64,
    ) -> Result<PcidSwitchPlan, KernelErrorCode> {
        let cap = if SLOTS > 64 { 64 } else { SLOTS };
        if vspace_id == 0 || cap == 0 || pml4_phys == 0 || !pml4_phys.is_multiple_of(PAGE_BYTES) {
            return Err(KernelErrorCode::InvalidField);
        }
        self.clock = self.clock.wrapping_add(1);
        let now = self.clock;

        // Scan only occupied slots via bit-scan (`mask &= mask - 1`).
        let mut mask = self.used_mask;
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if self.vspace_ids[idx] == vspace_id {
                self.last_use[idx] = now;
                self.hits = self.hits.saturating_add(1);
                let pcid = (idx as u16) + 1;
                let cr3_value = encode_cr3_with_pcid(pml4_phys, pcid, true)?;
                return Ok(PcidSwitchPlan {
                    pcid,
                    cr3_value,
                    flush_pcid_tlb: false,
                    cache_hit: true,
                });
            }
        }

        // Miss: allocate an unused slot if available, else evict the LRU slot.
        self.misses = self.misses.saturating_add(1);
        let full_mask = valid_mask_u64(cap);
        let free_mask = (!self.used_mask) & full_mask;
        let slot = if free_mask != 0 {
            let idx = free_mask.trailing_zeros() as usize;
            self.used_mask |= 1u64 << idx;
            idx
        } else {
            let mut lru_idx = 0usize;
            let mut lru_tick = self.last_use[0];
            let mut i = 1usize;
            while i < cap {
                if self.last_use[i] < lru_tick {
                    lru_tick = self.last_use[i];
                    lru_idx = i;
                }
                i += 1;
            }
            lru_idx
        };

        self.vspace_ids[slot] = vspace_id;
        self.last_use[slot] = now;
        let pcid = (slot as u16) + 1;
        // Miss / reuse clears CR3 bit 63 so hardware flushes stale TLB entries for this PCID only.
        let cr3_value = encode_cr3_with_pcid(pml4_phys, pcid, false)?;
        Ok(PcidSwitchPlan {
            pcid,
            cr3_value,
            flush_pcid_tlb: true,
            cache_hit: false,
        })
    }

    /// Evict `vspace_id` from this CPU's PCID cache (e.g., on VSpace teardown), returning its PCID.
    pub fn invalidate_vspace(&mut self, vspace_id: u64) -> Option<u16> {
        let mut mask = self.used_mask;
        while mask != 0 {
            let idx = mask.trailing_zeros() as usize;
            mask &= mask - 1;
            if self.vspace_ids[idx] == vspace_id {
                self.used_mask &= !(1u64 << idx);
                self.vspace_ids[idx] = 0;
                self.last_use[idx] = 0;
                return Some((idx as u16) + 1);
            }
        }
        None
    }

    /// Clear all cached PCIDs (e.g., after global TLB flush).
    pub fn flush_all(&mut self) {
        self.used_mask = 0;
        self.vspace_ids.fill(0);
        self.last_use.fill(0);
    }
}

#[cfg(all(target_arch = "x86_64", not(miri)))]
#[repr(C)]
struct InvpcidDesc {
    pcid: u64,
    addr: u64,
}

/// `INVPCID` type 0: invalidate single linear address for one PCID.
pub const INVPCID_TYPE_INDIVIDUAL_ADDR: u64 = 0;
/// `INVPCID` type 1: invalidate all non-global entries for one PCID.
pub const INVPCID_TYPE_SINGLE_CTX: u64 = 1;
/// `INVPCID` type 2: invalidate all contexts including global entries.
pub const INVPCID_TYPE_ALL_CTX_INCL_GLOBAL: u64 = 2;
/// `INVPCID` type 3: invalidate all contexts excluding global entries.
pub const INVPCID_TYPE_ALL_CTX_EXCL_GLOBAL: u64 = 3;

/// Unified hardware `INVPCID` instruction (`type 0..=3`, `mm` bucket: 2 unsafe tokens total).
///
/// # Safety
/// Must execute in Ring 0 with a valid canonical `vaddr` (for type 0) and `pcid <= MAX_PCID`.
#[cfg(all(target_arch = "x86_64", not(miri)))]
pub unsafe fn invpcid_hw(inv_type: u64, pcid: u16, vaddr: u64) -> Result<(), KernelErrorCode> {
    if inv_type > INVPCID_TYPE_ALL_CTX_EXCL_GLOBAL || pcid > MAX_PCID {
        return Err(KernelErrorCode::InvalidField);
    }
    if !CpuFeatures::detect().has_invpcid() {
        return Err(KernelErrorCode::Unsupported);
    }
    let desc = InvpcidDesc {
        pcid: u64::from(pcid),
        addr: vaddr,
    };
    // SAFETY: Caller verified Ring 0 execution; `CpuFeatures::detect().has_invpcid()` confirmed
    // CPUID.07H:EBX[10] support; `desc` is a valid 16-byte stack descriptor for `inv_type <= 3`.
    unsafe {
        core::arch::asm!(
            "invpcid {ty}, [{desc}]",
            ty = in(reg) inv_type,
            desc = in(reg) &desc,
            options(nostack, preserves_flags)
        );
    }
    Ok(())
}

const _: () = {
    assert!(core::mem::align_of::<PerCpuPcidCache<16>>() == 64);
};
