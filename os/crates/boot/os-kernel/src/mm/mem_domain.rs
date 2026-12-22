//! Ring 0 physical memory domain controller (`KernelFrameDomain`, `#![cfg(target_os = "none")]`).
//!
//! Manages a reusable 2 MiB (`512 x 4 KiB`) bitmap-backed physical frame domain with
//! per-domain quota accounting (`0..15`), O(1) bit-scan alloc/free, and mandatory HHDM
//! zero-on-free scrubbing before any frame is returned to the pool.

#![cfg(target_os = "none")]

use core::sync::atomic::{AtomicBool, Ordering};

use os_abi::arch_port::FrameId;
use os_abi::constants::ABI_PAGE_BYTES_U64;
use os_abi::error::KernelErrorCode;
use os_arch_x86_64::paging::zero_frame;

const POOL_WORDS: usize = 8; // 512 x 4 KiB pages = 2 MiB reusable Ring 0 frame domain
const POOL_MAX_PAGES: usize = POOL_WORDS * 64;
const DOMAIN_PAGE_QUOTA: u16 = 256; // Hard per-domain cap (1 MiB) so no single domain starves others

struct KernelMemoryDomainState {
    hhdm: u64,
    base_phys: u64,
    total_pages: u16,
    used_pages: u16,
    nonempty_mask: u8,
    double_free_rejects: u32,
    free_bits: [u64; POOL_WORDS],
    domain_ids: [u16; 16],
    domain_used: [u16; 16],
}

static MEM_DOMAIN_LOCK: AtomicBool = AtomicBool::new(false);
static mut MEM_DOMAIN: KernelMemoryDomainState = KernelMemoryDomainState {
    hhdm: 0,
    base_phys: 0,
    total_pages: 0,
    used_pages: 0,
    nonempty_mask: 0,
    double_free_rejects: 0,
    free_bits: [0; POOL_WORDS],
    domain_ids: [0; 16],
    domain_used: [0; 16],
};

#[inline(never)]
fn acquire_mem_domain() -> &'static mut KernelMemoryDomainState {
    while MEM_DOMAIN_LOCK
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
    let p = &raw mut MEM_DOMAIN;
    // SAFETY: Caller holds `MEM_DOMAIN_LOCK` (`Acquire`) until releasing `MEM_DOMAIN_LOCK`.
    unsafe { &mut *p }
}

/// Seed the reusable Ring 0 physical frame domain once on BSP boot.
#[cold]
pub fn init_kernel_memory_domains(hhdm: u64, base: u64, end: u64, _total_usable_pages: u64) {
    if hhdm == 0 || base == 0 || end <= base {
        return;
    }
    let p = &raw mut MEM_DOMAIN;
    // SAFETY: Invoked once on single-BSP boot prior to AP launch or CPL3 entry.
    unsafe {
        let st = &mut *p;
        if st.total_pages == 0 {
            let aligned = (base.saturating_add(4095)) & !4095u64;
            let pages = (((end.saturating_sub(aligned)) >> 12) as usize).min(POOL_MAX_PAGES);
            let full_words = pages >> 6;
            st.hhdm = hhdm;
            st.base_phys = aligned;
            st.total_pages = (full_words << 6) as u16;
            for slot in st.free_bits.iter_mut().take(full_words) {
                *slot = u64::MAX;
            }
            st.nonempty_mask = ((1u16 << full_words) - 1) as u8;
        }
    }
}

#[inline(never)]
fn find_domain_slot(st: &mut KernelMemoryDomainState, domain_id: u16, create: bool) -> usize {
    let key = domain_id.max(1);
    let mut free = 16usize;
    let mut i = 0usize;
    while i < 16 {
        let id = st.domain_ids[i];
        if id == key {
            return i;
        }
        if id == 0 && free == 16 {
            free = i;
        }
        i += 1;
    }
    if create && free < 16 {
        st.domain_ids[free] = key;
        return free;
    }
    16
}

/// Allocate one zeroed 4 KiB physical frame charged against `domain_id`'s Ring 0 quota in O(1)
/// via 2-level `nonempty_mask` TZCNT lookup (0 linear word scan, 0 domain-ID modulo aliasing).
#[inline(never)]
pub fn alloc_zeroed_frame_for(domain_id: u16) -> Result<FrameId, KernelErrorCode> {
    let st = acquire_mem_domain();
    let mut out = Err(KernelErrorCode::QuotaExceeded);
    let slot = if st.total_pages != 0 && st.nonempty_mask != 0 {
        find_domain_slot(st, domain_id, true)
    } else {
        16
    };
    if slot < 16 && st.domain_used[slot] < DOMAIN_PAGE_QUOTA {
        let w = (st.nonempty_mask.trailing_zeros() as usize) & (POOL_WORDS - 1);
        let word = &mut st.free_bits[w];
        let b = word.trailing_zeros() as usize;
        *word &= !(1u64 << b);
        if *word == 0 {
            st.nonempty_mask &= !(1u8 << w);
        }
        st.used_pages = st.used_pages.saturating_add(1);
        st.domain_used[slot] = st.domain_used[slot].saturating_add(1);
        let frame = FrameId(st.base_phys + (((w << 6) | b) as u64) * ABI_PAGE_BYTES_U64);
        let _ = zero_frame(st.hhdm, frame);
        out = Ok(frame);
    }
    MEM_DOMAIN_LOCK.store(false, Ordering::Release);
    out
}

/// Zero-scrub a 4 KiB physical frame through HHDM, credit `domain_id`, and return it for reuse.
#[cold]
#[inline(never)]
pub fn free_and_scrub_frame_for(domain_id: u16, frame: FrameId) -> bool {
    if (frame.0 & 4095) != 0 {
        return false;
    }
    let st = acquire_mem_domain();
    let idx = (frame.0.wrapping_sub(st.base_phys) >> 12) as usize;
    let mut ok = false;
    if frame.0 >= st.base_phys && idx < usize::from(st.total_pages).min(POOL_MAX_PAGES) {
        let w = idx >> 6;
        let bit = 1u64 << (idx & 63);
        if (st.free_bits[w] & bit) == 0 {
            let _ = zero_frame(st.hhdm, frame);
            st.free_bits[w] |= bit;
            st.nonempty_mask |= 1u8 << w;
            st.used_pages = st.used_pages.saturating_sub(1);
            let slot = find_domain_slot(st, domain_id, false);
            if slot < 16 {
                st.domain_used[slot] = st.domain_used[slot].saturating_sub(1);
                if st.domain_used[slot] == 0 {
                    st.domain_ids[slot] = 0;
                }
            }
            ok = true;
        } else {
            st.double_free_rejects = st.double_free_rejects.saturating_add(1);
        }
    }
    MEM_DOMAIN_LOCK.store(false, Ordering::Release);
    ok
}

/// Live physical frame usage (`in_use_dynamic_pages`) for Domain A fast status.
#[inline]
pub fn live_used_pages() -> u64 {
    let p = &raw const MEM_DOMAIN;
    // SAFETY: Single-core BSP read of `.bss` counter updated under `MEM_DOMAIN_LOCK`.
    unsafe { u64::from((*p).used_pages) }
}

/// Active HHDM offset initialized during BSP boot (used by Ring 0 demand paging).
#[inline]
pub fn hhdm_offset() -> u64 {
    let p = &raw const MEM_DOMAIN;
    // SAFETY: Single-core BSP read of boot-immutable `.bss` HHDM base.
    unsafe { (*p).hhdm }
}
