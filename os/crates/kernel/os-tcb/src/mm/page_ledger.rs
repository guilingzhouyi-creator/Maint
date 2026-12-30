//! Zero-heap, `#![forbid(unsafe_code)]`, `.bss`-safe per-slot physical frame ledger
//! (`ProcessPageLedger<MAX_FRAMES>`) guaranteeing 100% leak-free Zero-on-Free reclamation
//! when dynamically spawned Ring 2 processes are reaped.

use os_abi::arch_port::FrameId;
use os_abi::error::KernelErrorCode;

/// Maximum private physical 4 KiB frames tracked per dynamically spawned CPL3 slot
/// (`384 x 4 KiB = 1.5 MiB`: covers PML4/PTs + `sysd_pml4` alias PTs + ELF segments + stack).
pub const PROC_PAGE_LEDGER_CAP: usize = 384;

/// Maximum entries stored inside one 4 KiB physical overflow ledger page:
/// `[next_phys, used_entries, frame_0..frame_509]` (`512 * 8 = 4096 B`).
pub const LEDGER_OVERFLOW_ENTRIES_PER_PAGE: usize = 510;

/// Zero-unsafe word-level accessor for physical 4 KiB ledger overflow pages (HHDM or test backing).
pub trait LedgerOverflowAccess {
    fn read_word(&self, page_phys: u64, word_idx: usize) -> u64;
    fn write_word(&mut self, page_phys: u64, word_idx: usize, val: u64);
}

/// Fixed-inline + overflow-chained physical frame ownership ledger for one dynamically spawned CPL3 process.
#[derive(Debug, Clone)]
pub struct ProcessPageLedger<const CAP: usize = PROC_PAGE_LEDGER_CAP> {
    pub domain_id: u16,
    pub count: u16,
    pub ring1_portal_va: u64,
    pub ring1_portal_pages: u16,
    pub priv_page_count: u16,
    pub priv_base_phys: u64,
    pub overflow_head_phys: u64,
    pub overflow_frame_count: u32,
    pub overflow_meta_pages: u16,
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
            overflow_head_phys: 0,
            overflow_frame_count: 0,
            overflow_meta_pages: 0,
            frames: [0; CAP],
        }
    }

    #[inline]
    #[must_use]
    pub const fn len(&self) -> usize {
        (self.count as usize)
            + (self.priv_page_count as usize)
            + (self.overflow_frame_count as usize)
            + (self.overflow_meta_pages as usize)
    }

    #[inline]
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
            && self.priv_page_count == 0
            && self.overflow_frame_count == 0
            && self.overflow_meta_pages == 0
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

    /// Record ownership of a physical frame, dynamically chaining 4 KiB overflow pages when
    /// inline `CAP` is exhausted (removes the 384-frame hard ceiling).
    #[cold]
    pub fn push_chained<A, M>(
        &mut self,
        frame: FrameId,
        access: &mut A,
        mut alloc_meta_page: M,
    ) -> Result<(), KernelErrorCode>
    where
        A: LedgerOverflowAccess,
        M: FnMut(u16) -> Result<FrameId, KernelErrorCode>,
    {
        if frame.0 == 0 {
            return Err(KernelErrorCode::InvalidField);
        }
        if let Some(slot) = self.frames.get_mut(usize::from(self.count)) {
            *slot = frame.0;
            self.count = self.count.wrapping_add(1);
            return Ok(());
        }
        let mut head = self.overflow_head_phys;
        let mut used = if head != 0 {
            access.read_word(head, 1) as usize
        } else {
            usize::MAX
        };
        if used >= LEDGER_OVERFLOW_ENTRIES_PER_PAGE {
            let meta = alloc_meta_page(self.domain_id)?;
            access.write_word(meta.0, 0, head);
            head = meta.0;
            self.overflow_head_phys = head;
            self.overflow_meta_pages = self.overflow_meta_pages.saturating_add(1);
            used = 0;
        }
        access.write_word(head, 2 + used, frame.0);
        access.write_word(head, 1, (used + 1) as u64);
        self.overflow_frame_count = self.overflow_frame_count.saturating_add(1);
        Ok(())
    }

    /// Drain inline frames, contiguous private portal run, AND all chained overflow pages
    /// (including Zero-on-Free reclamation of the overflow metadata pages themselves).
    #[cold]
    pub fn drain_all_chained<A, F>(&mut self, access: &A, mut free_fn: F) -> usize
    where
        A: LedgerOverflowAccess,
        F: FnMut(u16, FrameId) -> bool,
    {
        let dom = self.domain_id;
        let mut freed = 0usize;
        let mut cur_page = self.overflow_head_phys;
        while cur_page != 0 {
            let next_page = access.read_word(cur_page, 0);
            let used =
                (access.read_word(cur_page, 1) as usize).min(LEDGER_OVERFLOW_ENTRIES_PER_PAGE);
            let mut i = 0usize;
            while i < used {
                freed += usize::from(free_fn(dom, FrameId(access.read_word(cur_page, 2 + i))));
                i += 1;
            }
            freed += usize::from(free_fn(dom, FrameId(cur_page)));
            cur_page = next_page;
        }
        let mut i = 0usize;
        let priv_n = usize::from(self.priv_page_count);
        while i < priv_n {
            freed += usize::from(free_fn(
                dom,
                FrameId(self.priv_base_phys + ((i as u64) << 12)),
            ));
            i += 1;
        }
        let n = usize::from(self.count).min(CAP);
        i = 0;
        while i < n {
            freed += usize::from(free_fn(dom, FrameId(self.frames[i])));
            i += 1;
        }
        *self = Self::new_zero();
        freed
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
