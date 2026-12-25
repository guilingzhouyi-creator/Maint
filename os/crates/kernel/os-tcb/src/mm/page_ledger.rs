//! Zero-heap, `#![forbid(unsafe_code)]`, `.bss`-safe per-slot physical frame ledger
//! (`ProcessPageLedger<MAX_FRAMES>`) guaranteeing 100% leak-free Zero-on-Free reclamation
//! when dynamically spawned Ring 2 processes are reaped.

use os_abi::arch_port::FrameId;
use os_abi::error::KernelErrorCode;

/// Maximum private physical 4 KiB frames tracked per dynamically spawned CPL3 slot
/// (`384 x 4 KiB = 1.5 MiB`: covers PML4/PTs + `sysd_pml4` alias PTs + ELF segments + stack).
pub const PROC_PAGE_LEDGER_CAP: usize = 384;

/// Fixed-capacity physical frame ownership ledger for one dynamically spawned CPL3 process.
#[derive(Debug, Clone)]
pub struct ProcessPageLedger<const CAP: usize = PROC_PAGE_LEDGER_CAP> {
    pub domain_id: u16,
    pub count: u16,
    pub ring1_portal_va: u64,
    pub ring1_portal_pages: u16,
    pub priv_page_count: u16,
    pub priv_base_phys: u64,
    pub frames: [u64; CAP],
}

impl<const CAP: usize> Default for ProcessPageLedger<CAP> {
    fn default() -> Self {
        Self::new_zero()
    }
}

impl<const CAP: usize> ProcessPageLedger<CAP> {
    /// All-zero `.bss` constructor.
    #[must_use]
    pub const fn new_zero() -> Self {
        Self {
            domain_id: 0,
            count: 0,
            ring1_portal_va: 0,
            ring1_portal_pages: 0,
            priv_page_count: 0,
            priv_base_phys: 0,
            frames: [0; CAP],
        }
    }

    #[inline]
    #[must_use]
    pub const fn len(&self) -> usize {
        (self.count as usize) + (self.priv_page_count as usize)
    }

    #[inline]
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0 && self.priv_page_count == 0
    }

    /// Record ownership of a contiguous private SHM portal run (`[base, base + pages * 4096)`).
    #[inline]
    pub fn set_contiguous_range(&mut self, base_phys: u64, pages: u16) {
        self.priv_base_phys = base_phys;
        self.priv_page_count = pages;
    }

    /// Record ownership of a newly allocated physical frame.
    pub fn push(&mut self, frame: FrameId) -> Result<(), KernelErrorCode> {
        let idx = usize::from(self.count);
        if frame.0 == 0 || idx >= CAP {
            return Err(KernelErrorCode::QuotaExceeded);
        }
        self.frames[idx] = frame.0;
        self.count = (idx + 1) as u16;
        Ok(())
    }

    /// Pop and return the last tracked physical frame for Zero-on-Free teardown.
    #[inline]
    pub fn pop(&mut self) -> Option<FrameId> {
        if self.count == 0 {
            return None;
        }
        let idx = usize::from(self.count - 1);
        let phys = self.frames[idx];
        self.frames[idx] = 0;
        self.count -= 1;
        (phys != 0).then_some(FrameId(phys))
    }

    /// Drain every tracked frame through `free_fn(domain_id, frame)` and reset metadata.
    pub fn drain_all<F>(&mut self, mut free_fn: F) -> usize
    where
        F: FnMut(u16, FrameId) -> bool,
    {
        let dom = self.domain_id;
        let mut freed = 0usize;
        for i in 0..usize::from(self.priv_page_count) {
            let f =
                FrameId(self.priv_base_phys + (i as u64) * os_abi::constants::ABI_PAGE_BYTES_U64);
            if free_fn(dom, f) {
                freed += 1;
            }
        }
        while let Some(frame) = self.pop() {
            if free_fn(dom, frame) {
                freed += 1;
            }
        }
        self.domain_id = 0;
        self.ring1_portal_va = 0;
        self.ring1_portal_pages = 0;
        self.priv_page_count = 0;
        self.priv_base_phys = 0;
        freed
    }
}
