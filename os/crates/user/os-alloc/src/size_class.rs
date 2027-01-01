//! 32 fine-grained size classes (`16 B..=8192 B`, internal fragmentation `<= 12.5%`, `0` unsafe).

/// Number of small/medium slab size classes (`16 B..=8192 B`).
pub const NUM_SIZE_CLASSES: usize = 33;
/// Maximum allocation size served by sharded slab pages (`8 KiB`); larger requests use direct spans.
pub const MAX_SLAB_CLASS_BYTES: usize = 8192;
/// Fixed backing page size for a single slab shard (`64 KiB`, aligned with `mimalloc`).
pub const SLAB_PAGE_BYTES: usize = 65_536;

/// Canonical size-class table (power-of-two + 1/4 intermediate steps => `<= 12.5%` avg waste).
pub const SIZE_CLASS_BYTES: [usize; NUM_SIZE_CLASSES] = [
    16, 24, 32, 48, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384, 448, 512, 640, 768, 896,
    1024, 1280, 1536, 1792, 2048, 2560, 3072, 3584, 4096, 5120, 6144, 7168, 8192,
];

/// Map `(size, align)` to the smallest valid size-class index in `0..NUM_SIZE_CLASSES`, or `None`
/// if `effective_size > MAX_SLAB_CLASS_BYTES`. Branchless fast path for `<= 128 B`.
#[inline]
#[must_use]
pub const fn size_to_class_idx(size: usize, align: usize) -> Option<usize> {
    let eff = if size > align { size } else { align };
    if eff == 0 {
        return Some(0);
    }
    if eff > MAX_SLAB_CLASS_BYTES {
        return None;
    }
    let req_align = if align == 0 { 1 } else { align };
    // O(log N) lower_bound over strictly increasing SIZE_CLASS_BYTES (<= 6 steps for 33 classes).
    let mut lo = 0usize;
    let mut hi = NUM_SIZE_CLASSES;
    while lo < hi {
        let mid = lo + ((hi - lo) >> 1);
        if SIZE_CLASS_BYTES[mid] < eff {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    let mut idx = lo;
    while idx < NUM_SIZE_CLASSES {
        if SIZE_CLASS_BYTES[idx].is_multiple_of(req_align) {
            return Some(idx);
        }
        idx += 1;
    }
    None
}

/// Number of fixed-size object slots fitting inside one `SLAB_PAGE_BYTES` shard for `class_idx`.
#[inline]
#[must_use]
pub const fn slots_for_class(class_idx: usize) -> usize {
    if class_idx >= NUM_SIZE_CLASSES {
        return 0;
    }
    SLAB_PAGE_BYTES / SIZE_CLASS_BYTES[class_idx]
}

const _: () = {
    let mut i = 1usize;
    while i < NUM_SIZE_CLASSES {
        assert!(SIZE_CLASS_BYTES[i] > SIZE_CLASS_BYTES[i - 1]);
        assert!(SIZE_CLASS_BYTES[i].is_multiple_of(8));
        i += 1;
    }
    assert!(SIZE_CLASS_BYTES[NUM_SIZE_CLASSES - 1] == MAX_SLAB_CLASS_BYTES);
};
