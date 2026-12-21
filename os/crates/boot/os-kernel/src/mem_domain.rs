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
    free_bits: [u64; POOL_WORDS],
    domain_used: [u16; 16],
}

static MEM_DOMAIN_LOCK: AtomicBool = AtomicBool::new(false);
static mut MEM_DOMAIN: KernelMemoryDomainState = KernelMemoryDomainState {
    hhdm: 0,
    base_phys: 0,
    total_pages: 0,
    used_pages: 0,
    free_bits: [0; POOL_WORDS],
    domain_used: [0; 16],
};

#[inline(never)]
fn lock_mem_domain() {
    while MEM_DOMAIN_LOCK
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
}

/// Seed the reusable Ring 0 physical frame domain once on BSP boot.
#[cold]
pub fn init_kernel_memory_domains(hhdm: u64, base: u64, end: u64, _total_usable_pages: u64) {
    if hhdm == 0 || base == 0 || end <= base {
        return;
    }
    // SAFETY: Invoked once on single-BSP boot prior to AP launch or CPL3 entry.
    unsafe {
        let st = &mut *(&raw mut MEM_DOMAIN);
        if st.total_pages == 0 {
            let aligned = (base.saturating_add(ABI_PAGE_BYTES_U64 - 1)) & !(ABI_PAGE_BYTES_U64 - 1);
            let pages =
                (((end.saturating_sub(aligned)) / ABI_PAGE_BYTES_U64) as usize).min(POOL_MAX_PAGES);
            let full_words = pages >> 6;
            st.hhdm = hhdm;
            st.base_phys = aligned;
            st.total_pages = (full_words << 6) as u16;
            for w in &mut st.free_bits[..full_words] {
                *w = u64::MAX;
            }
        }
    }
}

/// Allocate one zeroed 4 KiB physical frame charged against `domain_id`'s Ring 0 quota in O(1).
#[inline(never)]
pub fn alloc_zeroed_frame_for(domain_id: u16) -> Result<FrameId, KernelErrorCode> {
    lock_mem_domain();
    let slot = usize::from(domain_id) & 15;
    // SAFETY: Protected by `MEM_DOMAIN_LOCK`.
    let res = unsafe {
        let st = &mut *(&raw mut MEM_DOMAIN);
        let mut out = Err(KernelErrorCode::QuotaExceeded);
        if st.total_pages != 0 && st.domain_used[slot] < DOMAIN_PAGE_QUOTA {
            for (w, word) in st.free_bits.iter_mut().enumerate() {
                if *word != 0 {
                    let b = word.trailing_zeros() as usize;
                    *word &= !(1u64 << b);
                    st.used_pages = st.used_pages.saturating_add(1);
                    st.domain_used[slot] = st.domain_used[slot].saturating_add(1);
                    let idx = (w << 6) | b;
                    let frame = FrameId(st.base_phys + (idx as u64) * ABI_PAGE_BYTES_U64);
                    let _ = zero_frame(st.hhdm, frame);
                    out = Ok(frame);
                    break;
                }
            }
        }
        out
    };
    MEM_DOMAIN_LOCK.store(false, Ordering::Release);
    res
}

/// Zero-scrub a 4 KiB physical frame through HHDM, credit `domain_id`, and return it for reuse.
#[cold]
pub fn free_and_scrub_frame_for(domain_id: u16, frame: FrameId) -> bool {
    if frame.0 == 0 || !frame.0.is_multiple_of(ABI_PAGE_BYTES_U64) {
        return false;
    }
    lock_mem_domain();
    let slot = usize::from(domain_id) & 15;
    // SAFETY: Protected by `MEM_DOMAIN_LOCK`; scrubs frame via HHDM before marking free.
    let ok = unsafe {
        let st = &mut *(&raw mut MEM_DOMAIN);
        let idx = (frame.0.wrapping_sub(st.base_phys) / ABI_PAGE_BYTES_U64) as usize;
        if frame.0 >= st.base_phys && idx < usize::from(st.total_pages) {
            let w = idx >> 6;
            let bit = 1u64 << (idx & 63);
            if (st.free_bits[w] & bit) == 0 {
                let _ = zero_frame(st.hhdm, frame);
                st.free_bits[w] |= bit;
                st.used_pages = st.used_pages.saturating_sub(1);
                st.domain_used[slot] = st.domain_used[slot].saturating_sub(1);
                true
            } else {
                false
            }
        } else {
            false
        }
    };
    MEM_DOMAIN_LOCK.store(false, Ordering::Release);
    ok
}

/// Live physical frame usage (`in_use_dynamic_pages`) for Domain A fast status.
#[inline]
pub fn live_used_pages() -> u64 {
    // SAFETY: Single-core BSP read of `.bss` counter updated under `MEM_DOMAIN_LOCK`.
    unsafe { u64::from((*(&raw const MEM_DOMAIN)).used_pages) }
}
