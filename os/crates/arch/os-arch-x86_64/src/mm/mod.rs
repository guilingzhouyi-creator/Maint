//! Zero-heap physical frame allocators (`BuddyFrameAllocator`, `PerCpuFrameMagazine`,
//! `PreZeroedFramePool`, `HysteresisFrameMagazine`) and 12-bit x86_64 PCID cache (`INVPCID`).

pub use cache_ops::buddy_alloc;
pub mod cache_ops;
pub use cache_ops::cluster_pool;
pub mod pcid;
pub use cache_ops::pt_xray;
pub use pcid::prezero_pool;
pub use pcid::remote_inbox;

pub use buddy_alloc::{
    BUDDY_MAX_ORDER, BUDDY_ZONE_PAGES, BuddyFrameAllocator, PerCpuFrameMagazine,
};
pub use cache_ops::{CACHE_LINE_BYTES, HwCachePersist, cache_writeback_line_hw, prefetch_read_t0};
pub use cluster_pool::{HUGE_PAGE_2M_BYTES, HugeFrameMagazine, PerClusterFramePool, ScrubWorkItem};
pub use pcid::{
    CR3_PCID_NO_FLUSH, INVPCID_TYPE_ALL_CTX_EXCL_GLOBAL, INVPCID_TYPE_ALL_CTX_INCL_GLOBAL,
    INVPCID_TYPE_INDIVIDUAL_ADDR, INVPCID_TYPE_SINGLE_CTX, MAX_PCID, PcidPool, PcidSwitchPlan,
    PerCpuPcidCache, encode_cr3_with_pcid,
};
pub use prezero_pool::{MAX_BG_SCRUB_PER_QUANTUM, PreZeroedFramePool};
pub use remote_inbox::{HysteresisFrameMagazine, RemoteFreeInbox};
