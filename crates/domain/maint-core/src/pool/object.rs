use super::PoolStats;
use std::ops::{Deref, DerefMut};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};

/// Generic bounded RAII object pool reusing heap containers/buffers across threads without unsafe code.
pub struct ObjectPool<T: Default, F: Fn() -> T> {
    slots: Mutex<Vec<T>>,
    factory: F,
    reset: fn(&mut T),
    retain_check: fn(&T) -> bool,
    max_slots: AtomicUsize,
    hits: AtomicU64,
    misses: AtomicU64,
    evictions: AtomicU64,
}

impl<T: Default, F: Fn() -> T> ObjectPool<T, F> {
    #[must_use]
    pub fn new(
        max_slots: usize,
        factory: F,
        reset: fn(&mut T),
        retain_check: fn(&T) -> bool,
    ) -> Self {
        Self {
            slots: Mutex::new(Vec::new()),
            factory,
            reset,
            retain_check,
            max_slots: AtomicUsize::new(max_slots.max(1)),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            evictions: AtomicU64::new(0),
        }
    }

    pub fn set_max_slots(&self, max_slots: usize) {
        self.max_slots.store(max_slots.max(1), Ordering::Relaxed);
    }

    /// Release surplus pooled items down to `keep_slots` during idle periods.
    pub fn shrink_to_max(&self, keep_slots: usize) -> usize {
        let Ok(mut g) = self.slots.lock() else {
            return 0;
        };
        let before = g.len();
        if before > keep_slots {
            g.truncate(keep_slots);
            g.shrink_to_fit();
        }
        before.saturating_sub(g.len())
    }

    #[must_use]
    pub fn acquire(&self) -> PooledGuard<'_, T, F> {
        let reused = self.slots.lock().ok().and_then(|mut g| g.pop());
        let item = match reused {
            Some(mut v) => {
                self.hits.fetch_add(1, Ordering::Relaxed);
                (self.reset)(&mut v);
                v
            }
            None => {
                self.misses.fetch_add(1, Ordering::Relaxed);
                (self.factory)()
            }
        };
        PooledGuard { pool: self, item }
    }

    fn recycle(&self, mut item: T) {
        if (self.retain_check)(&item) {
            (self.reset)(&mut item);
            let cap = self.max_slots.load(Ordering::Relaxed);
            if let Ok(mut g) = self.slots.lock()
                && g.len() < cap
            {
                g.push(item);
                return;
            }
        }
        self.evictions.fetch_add(1, Ordering::Relaxed);
    }

    #[must_use]
    pub fn stats(&self) -> PoolStats {
        let entries = self.slots.lock().map_or(0, |g| g.len());
        PoolStats {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            evictions: self.evictions.load(Ordering::Relaxed),
            entries,
        }
    }
}

pub struct PooledGuard<'a, T: Default, F: Fn() -> T> {
    pool: &'a ObjectPool<T, F>,
    item: T,
}

impl<T: Default, F: Fn() -> T> Deref for PooledGuard<'_, T, F> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.item
    }
}

impl<T: Default, F: Fn() -> T> DerefMut for PooledGuard<'_, T, F> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.item
    }
}

impl<T: Default, F: Fn() -> T> Drop for PooledGuard<'_, T, F> {
    fn drop(&mut self) {
        let returned = std::mem::take(&mut self.item);
        self.pool.recycle(returned);
    }
}

pub type PathVecPool = ObjectPool<Vec<PathBuf>, fn() -> Vec<PathBuf>>;

fn make_path_vec() -> Vec<PathBuf> {
    Vec::with_capacity(64)
}

fn reset_path_vec(v: &mut Vec<PathBuf>) {
    v.clear();
}

fn retain_path_vec(v: &Vec<PathBuf>) -> bool {
    v.capacity() <= 8192
}

static GLOBAL_PATH_VEC_POOL: OnceLock<PathVecPool> = OnceLock::new();

#[must_use]
pub fn global_path_vec_pool() -> &'static PathVecPool {
    GLOBAL_PATH_VEC_POOL
        .get_or_init(|| ObjectPool::new(16, make_path_vec, reset_path_vec, retain_path_vec))
}

pub type AlignedU64Pool = ObjectPool<Vec<u64>, fn() -> Vec<u64>>;
pub type U16ScratchPool = ObjectPool<Vec<u16>, fn() -> Vec<u16>>;

fn make_aligned_u64_vec() -> Vec<u64> {
    vec![0u64; crate::config::catalog::DEFAULT_ALIGNED_U64_BASE_LEN]
}

fn reset_aligned_u64_vec(v: &mut Vec<u64>) {
    if v.len() < crate::config::catalog::DEFAULT_ALIGNED_U64_BASE_LEN {
        v.resize(crate::config::catalog::DEFAULT_ALIGNED_U64_BASE_LEN, 0);
    }
}

fn retain_aligned_u64_vec(v: &Vec<u64>) -> bool {
    v.capacity() <= crate::config::catalog::DEFAULT_ALIGNED_U64_MAX_RETAIN_LEN
}

static GLOBAL_ALIGNED_U64_POOL: OnceLock<AlignedU64Pool> = OnceLock::new();

#[must_use]
pub fn global_aligned_u64_pool() -> &'static AlignedU64Pool {
    GLOBAL_ALIGNED_U64_POOL.get_or_init(|| {
        ObjectPool::new(
            crate::config::catalog::DEFAULT_ALIGNED_U64_POOL_SLOTS,
            make_aligned_u64_vec,
            reset_aligned_u64_vec,
            retain_aligned_u64_vec,
        )
    })
}

fn make_u16_scratch() -> Vec<u16> {
    Vec::with_capacity(crate::config::catalog::DEFAULT_U16_SCRATCH_BASE_CAP)
}

fn reset_u16_scratch(v: &mut Vec<u16>) {
    v.clear();
}

fn retain_u16_scratch(v: &Vec<u16>) -> bool {
    v.capacity() <= crate::config::catalog::DEFAULT_U16_SCRATCH_MAX_RETAIN_CAP
}

static GLOBAL_U16_SCRATCH_POOL: OnceLock<U16ScratchPool> = OnceLock::new();

#[must_use]
pub fn global_u16_scratch_pool() -> &'static U16ScratchPool {
    GLOBAL_U16_SCRATCH_POOL.get_or_init(|| {
        ObjectPool::new(16, make_u16_scratch, reset_u16_scratch, retain_u16_scratch)
    })
}

pub struct ByteBufferPool {
    slots: Mutex<Vec<Vec<u8>>>,
    shrink_tracker: Mutex<maint_primitives::WindowedShrinkTracker>,
    buf_capacity: usize,
    max_slots: AtomicUsize,
    hits: AtomicU64,
    misses: AtomicU64,
    evictions: AtomicU64,
}

pub struct PooledByteBuf<'a> {
    pool: &'a ByteBufferPool,
    buf: Option<Vec<u8>>,
}

impl Deref for PooledByteBuf<'_> {
    type Target = Vec<u8>;

    fn deref(&self) -> &Self::Target {
        match self.buf.as_ref() {
            Some(v) => v,
            None => &EMPTY_VEC,
        }
    }
}

impl DerefMut for PooledByteBuf<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.buf.get_or_insert_with(Vec::new)
    }
}

static EMPTY_VEC: Vec<u8> = Vec::new();

impl Drop for PooledByteBuf<'_> {
    fn drop(&mut self) {
        if let Some(mut v) = self.buf.take() {
            let cap_limit = self.pool.buf_capacity.saturating_mul(2);
            if v.capacity() <= cap_limit {
                if v.len() != self.pool.buf_capacity {
                    v.resize(self.pool.buf_capacity, 0);
                }
                let max_s = self.pool.max_slots.load(Ordering::Relaxed);
                if let Ok(mut g) = self.pool.slots.lock()
                    && g.len() < max_s
                {
                    g.push(v);
                    let cur_len = g.len();
                    if let Ok(mut tr) = self.pool.shrink_tracker.try_lock()
                        && let Some(target) = tr.observe(cur_len, max_s)
                    {
                        let keep = target.max(1);
                        if g.len() > keep {
                            g.truncate(keep);
                            g.shrink_to_fit();
                        }
                    }
                    return;
                }
            }
            self.pool.evictions.fetch_add(1, Ordering::Relaxed);
        }
    }
}

impl ByteBufferPool {
    #[must_use]
    pub fn new(buf_capacity: usize, max_slots: usize) -> Self {
        Self {
            slots: Mutex::new(Vec::new()),
            shrink_tracker: Mutex::new(maint_primitives::WindowedShrinkTracker::new(32, 1)),
            buf_capacity: buf_capacity.max(4096),
            max_slots: AtomicUsize::new(max_slots.max(1)),
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
            evictions: AtomicU64::new(0),
        }
    }

    pub fn set_max_slots(&self, max_slots: usize) {
        self.max_slots.store(max_slots.max(1), Ordering::Relaxed);
    }

    pub fn shrink_to_max(&self, keep_slots: usize) -> usize {
        let Ok(mut g) = self.slots.lock() else {
            return 0;
        };
        let before = g.len();
        if before > keep_slots {
            g.truncate(keep_slots);
            g.shrink_to_fit();
        }
        before.saturating_sub(g.len())
    }

    #[must_use]
    pub fn acquire(&self) -> PooledByteBuf<'_> {
        let reused = self.slots.lock().ok().and_then(|mut g| g.pop());
        let buf = match reused {
            Some(mut b) => {
                self.hits.fetch_add(1, Ordering::Relaxed);
                if b.len() != self.buf_capacity {
                    b.resize(self.buf_capacity, 0);
                }
                b
            }
            None => {
                self.misses.fetch_add(1, Ordering::Relaxed);
                vec![0u8; self.buf_capacity]
            }
        };
        PooledByteBuf {
            pool: self,
            buf: Some(buf),
        }
    }

    #[must_use]
    pub fn stats(&self) -> PoolStats {
        let entries = self.slots.lock().map_or(0, |g| g.len());
        PoolStats {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            evictions: self.evictions.load(Ordering::Relaxed),
            entries,
        }
    }
}

static GLOBAL_IO_BUFFER_POOL: OnceLock<ByteBufferPool> = OnceLock::new();

#[must_use]
pub fn global_io_buffer_pool() -> &'static ByteBufferPool {
    GLOBAL_IO_BUFFER_POOL.get_or_init(|| {
        ByteBufferPool::new(
            crate::config::catalog::DEFAULT_IO_BUF_BYTES,
            crate::config::catalog::DEFAULT_IO_BUF_POOL_SLOTS,
        )
    })
}

/// Release surplus pooled scratch buffers and oversized caches during idle daemon ticks.
pub fn shrink_idle_caches() -> usize {
    let mut freed = 0usize;
    if let Some(pool) = GLOBAL_IO_BUFFER_POOL.get() {
        freed = freed.saturating_add(pool.shrink_to_max(2));
    }
    if let Some(pool) = GLOBAL_PATH_VEC_POOL.get() {
        freed = freed.saturating_add(pool.shrink_to_max(2));
    }
    if let Some(pool) = GLOBAL_ALIGNED_U64_POOL.get() {
        freed = freed.saturating_add(pool.shrink_to_max(1));
    }
    if let Some(pool) = GLOBAL_U16_SCRATCH_POOL.get() {
        freed = freed.saturating_add(pool.shrink_to_max(2));
    }
    freed = freed.saturating_add(crate::store::shrink_row_count_cache());
    freed
}

/// Aggressive zero-retention pool drain intended for long-running daemons during idle windows.
pub fn shrink_idle_caches_aggressive() -> usize {
    let mut freed = 0usize;
    if let Some(pool) = GLOBAL_IO_BUFFER_POOL.get() {
        freed = freed.saturating_add(pool.shrink_to_max(0));
    }
    if let Some(pool) = GLOBAL_PATH_VEC_POOL.get() {
        freed = freed.saturating_add(pool.shrink_to_max(0));
    }
    if let Some(pool) = GLOBAL_ALIGNED_U64_POOL.get() {
        freed = freed.saturating_add(pool.shrink_to_max(0));
    }
    if let Some(pool) = GLOBAL_U16_SCRATCH_POOL.get() {
        freed = freed.saturating_add(pool.shrink_to_max(0));
    }
    freed = freed.saturating_add(crate::store::shrink_row_count_cache());
    freed
}
